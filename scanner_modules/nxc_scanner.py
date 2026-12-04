import json
import os
import shlex
import signal
import subprocess
from .runner import fix_permissions

# NetExec >= 1.3.0 compatibility notes (tested against 1.5.1):
# - "nxc smb --users/--groups" REMOVED -> use "nxc ldap --users/--groups"
# - [REMOVED] modules and their replacements:
#     ntlm_reflection   -> enum_cve
#     dfscoerce         -> coerce_plus
#     petitpotam        -> coerce_plus
#     printerbug        -> coerce_plus
#     shadowcoerce      -> coerce_plus
#     efsr_spray        -> coerce_plus (activates EFS automatically)
#     ldap-checker      -> native (shown in LDAP banner)
#     enum_trusts       -> --dc-list flag
#     pso               -> --pso flag
#     group-mem         -> --groups "<GROUP>" flag

# SMB modules that can run without credentials (null session friendly)
SMB_ANON_MODULES = [
    "coerce_plus",
    "enum_ca",
    "enum_cve",
    "ioxidresolver",
    "smbghost",
    "spooler",
    "webdav",
]

# SMB modules that require credentials
SMB_AUTH_MODULES = [
    "aws-credentials",
    "enum_av",
    "ms17-010",
    "printnightmare",
    "remove-mic",
    "sccm-recon6",
    "timeroast",
]

# LDAP modules that often work unauthenticated (null session)
LDAP_ANON_MODULES = [
    "adcs",
    "get-desc-users",
    "get-network",
    "get-unixUserPassword",
    "get-userPassword",
    "maq",
    "obsolete",
    "sccm",
    "subnets",
    "user-desc",
]

# LDAP modules that require credentials
LDAP_AUTH_MODULES = [
    "laps",
    "pre2k",
]

# DC-only modules (run only against Domain Controllers, require credentials)
DC_MODULES = [
    "badsuccessor",        # DMSA takeover (CVE-2025-53319)
    "dump-computers",
    "gpp_autologin",
    "gpp_password",
    "gpp_privileges",
    "nopac",               # CVE-2021-42278/42287
    "zerologon",           # CVE-2020-1472
]
# NOTE: resetnightmare (CVE-2026-27912) is NOT in the default lists: it is an
# active password-reset attack that requires explicit TARGET/NEW_PASSWORD/UPN_*
# options. Run it manually via config module_options when intended.


# Modules that actively attack/modify targets - only run when opsec_safe=false
OPSEC_UNSAFE_MODULES = [
    "zerologon",        # CVE-2020-1472 (check only, but very noisy)
    "timeroast",        # requests password hashes via NTP
    "pre2k",            # obtains TGTs for pre-created computers
    "nopac",            # CVE-2021-42278/42287 (check)
    "badsuccessor",     # DMSA takeover check
]

# DC modules that only support the LDAP protocol (nxc 1.5.1 supported_protocols)
DC_LDAP_MODULES = ["badsuccessor", "dump-computers"]


class NxcRunner:
    def __init__(self, config_file, inventory_file, checkpoint_file):
        self.config_file = config_file
        self.inventory_file = inventory_file
        self.checkpoint_file = checkpoint_file

        with open(config_file, 'r') as f:
            self.config = json.load(f)

        self.username = self.config.get('username', '')
        self.password = self.config.get('password', '')
        self.domain = self.config.get('domain', '')
        self.opsec_safe = self.config.get('opsec_safe', False)
        self.timeout = self.config.get('nxc_timeout', 0) or 0
        self.nxc_threads = self.config.get('nxc_threads') or self.config.get('threads', 100)

        base_output_dir = self.config.get('output_dir', 'scans')
        firm_name = self.config.get('firm_name', 'default')
        self.output_dir = os.path.join(base_output_dir, firm_name)

        if not os.path.exists(base_output_dir):
            os.makedirs(base_output_dir)
            fix_permissions(base_output_dir)

        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
            fix_permissions(self.output_dir)

        self.checkpoint = self._load_checkpoint()

    def _load_checkpoint(self):
        if not os.path.exists(self.checkpoint_file):
            return {'completed_scans': []}
        try:
            with open(self.checkpoint_file, 'r') as f:
                cp = json.load(f)
        except (json.JSONDecodeError, ValueError):
            # shared checkpoint file: tolerate a sibling's truncated save
            return {'completed_scans': []}
        if not isinstance(cp, dict) or 'completed_scans' not in cp:
            return {'completed_scans': []}
        return cp

    def _save_checkpoint(self):
        # atomic: SIGQUIT mid-save must not truncate the shared checkpoint
        tmp = self.checkpoint_file + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(self.checkpoint, f, indent=4)
        os.replace(tmp, self.checkpoint_file)
        fix_permissions(self.checkpoint_file)

    def _get_creds_args(self, ignore_domain=False):
        args = ["-u", self.username, "-p", self.password]
        if not ignore_domain:
            if self.domain in ('local-auth', 'localauth'):
                args.append("--local-auth")
            elif self.domain:
                args.extend(["-d", self.domain])
        return args

    def _kill_process_group(self, proc):
        """Kill the whole process group of a Popen started with start_new_session=True."""
        if proc is None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=10)
        except Exception:
            pass

    def _mark_completed(self, scan_id):
        if 'completed_scans' not in self.checkpoint:
            self.checkpoint['completed_scans'] = []
        if scan_id not in self.checkpoint['completed_scans']:
            self.checkpoint['completed_scans'].append(scan_id)
        self._save_checkpoint()

    def run_command(self, cmd_args, log_file, dry_run=False, force=False):
        # Use log filename as unique ID for checkpoint
        scan_id = f"nxc:{os.path.basename(log_file)}"

        if scan_id in self.checkpoint.get('completed_scans', []) and not force:
            print(f"Skipping already completed scan: {scan_id}")
            return

        full_cmd = list(cmd_args) + ["--log", log_file, "-t", str(self.nxc_threads), "--no-progress"]
        print(f"Running: {' '.join(shlex.quote(c) for c in full_cmd)}")
        if dry_run:
            return

        timeout_val = self.timeout if self.timeout and self.timeout > 0 else None
        proc = None
        has_sigquit = hasattr(signal, 'SIGQUIT')
        prev_sigquit = signal.getsignal(signal.SIGQUIT) if has_sigquit else None

        def _on_sigquit(signum, frame):
            self._kill_process_group(proc)
            raise SystemExit(128 + signum)

        try:
            if has_sigquit:
                signal.signal(signal.SIGQUIT, _on_sigquit)
            # detached children orphan on TERM/HUP and keep writing the same
            # --log files; kill the group on any fatal signal
            prev_term = signal.getsignal(signal.SIGTERM)
            prev_hup = signal.getsignal(signal.SIGHUP) if hasattr(signal, 'SIGHUP') else None
            signal.signal(signal.SIGTERM, _on_sigquit)
            if hasattr(signal, 'SIGHUP'):
                signal.signal(signal.SIGHUP, _on_sigquit)

            proc = subprocess.Popen(
                full_cmd,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
            )
            proc.wait(timeout=timeout_val)
            if os.path.exists(log_file):
                fix_permissions(log_file)
            if proc.returncode == 0:
                self._mark_completed(scan_id)
            else:
                print(f"Command exited with code {proc.returncode}; not marking checkpoint complete: {scan_id}")
        except subprocess.TimeoutExpired:
            print(f"\n[!] Command timed out ({self.timeout}s), killing process group: {scan_id}")
            self._kill_process_group(proc)
            if os.path.exists(log_file):
                fix_permissions(log_file)
            self._mark_completed(scan_id)
        except KeyboardInterrupt:
            print("\n[!] Skipping current nxc command...")
            self._kill_process_group(proc)
            if os.path.exists(log_file):
                fix_permissions(log_file)
            return
        except SystemExit:
            if os.path.exists(log_file):
                fix_permissions(log_file)
            raise
        except Exception as e:
            print(f"Error running command: {e}")
            self._kill_process_group(proc)
            if os.path.exists(log_file):
                fix_permissions(log_file)
        finally:
            if has_sigquit and prev_sigquit is not None:
                signal.signal(signal.SIGQUIT, prev_sigquit)
            if prev_term is not None:
                signal.signal(signal.SIGTERM, prev_term)
            if hasattr(signal, 'SIGHUP') and prev_hup is not None:
                signal.signal(signal.SIGHUP, prev_hup)

    def get_targets_for_port(self, port):
        targets = []
        if not os.path.exists(self.inventory_file):
            return targets

        with open(self.inventory_file, 'r') as f:
            inventory = json.load(f)

        for ip, info in inventory.items():
            tcp_ports = info.get('tcp', [])
            udp_ports = info.get('udp', [])
            if port in tcp_ports or port in udp_ports:
                targets.append(ip)
        return targets

    def is_dc(self, ip, inventory):
        info = inventory.get(ip, {})
        tcp_ports = info.get('tcp', [])
        # Heuristic: DCs expose SMB + Kerberos + LDAP
        return 445 in tcp_ports and 88 in tcp_ports and 389 in tcp_ports

    def run_scan(self, dry_run=False, force=False):
        print("Starting NetExec (nxc) Scan...")

        if not os.path.exists(self.inventory_file):
            print("Inventory file not found. Skipping nxc scan.")
            return

        with open(self.inventory_file, 'r') as f:
            inventory = json.load(f)

        # SMB (445)
        smb_targets = self.get_targets_for_port(445)
        if smb_targets:
            self.scan_smb(smb_targets, inventory, dry_run, force)

        # LDAP (389/636) — hosts often expose both; dedup to avoid duplicate targets per command
        ldap_targets = list(dict.fromkeys(
            self.get_targets_for_port(389) + self.get_targets_for_port(636)
        ))
        if ldap_targets:
            self.scan_ldap(ldap_targets, dry_run, force)

        # WINRM (5985/5986)
        winrm_targets = self.get_targets_for_port(5985) + self.get_targets_for_port(5986)
        if winrm_targets:
            self.scan_protocol('winrm', list(set(winrm_targets)), dry_run, force=force)

        # MSSQL (1433)
        mssql_targets = self.get_targets_for_port(1433)
        if mssql_targets:
            self.scan_protocol('mssql', mssql_targets, dry_run, force=force)

        # SSH (22)
        ssh_targets = self.get_targets_for_port(22)
        if ssh_targets:
            self.scan_protocol('ssh', ssh_targets, dry_run, ignore_domain=True, force=force)

        # FTP (21) - nxc 1.5.1 ftp accepts neither -d nor --local-auth
        ftp_targets = self.get_targets_for_port(21)
        if ftp_targets:
            self.scan_protocol('ftp', ftp_targets, dry_run, ignore_domain=True, force=force)

        # RDP (3389)
        rdp_targets = self.get_targets_for_port(3389)
        if rdp_targets:
            self.scan_protocol('rdp', rdp_targets, dry_run, force=force)

        # NFS (111)
        nfs_targets = self.get_targets_for_port(111)
        if nfs_targets:
            self.scan_protocol('nfs', nfs_targets, dry_run, ignore_domain=True, force=force)

        # WMI (135) - Special case for extended modules
        wmi_targets = self.get_targets_for_port(135)
        if wmi_targets:
            self.scan_protocol('wmi', wmi_targets, dry_run, force=force)

    def scan_smb(self, targets, inventory, dry_run, force=False):
        base_log = os.path.join(self.output_dir, "nxc_smb")

        # ---- 1. Anonymous / null session checks (no creds needed) ----
        self.run_command(["nxc", "smb", *targets, "--shares"], f"{base_log}_anon_shares.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "--pass-pol"], f"{base_log}_anon_passpol.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "--smb-sessions"], f"{base_log}_anon_sessions.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "--gen-relay-list", f"{base_log}_relay_list.txt"], f"{base_log}_genrelaylist.txt", dry_run, force)

        for module in SMB_ANON_MODULES:
            self.run_command(["nxc", "smb", *targets, "-M", module], f"{base_log}_anon_{module}.txt", dry_run, force)

        # ---- 2. Null session (empty user/pass) ----
        self.run_command(["nxc", "smb", *targets, "-u", "", "-p", "", "--shares"], f"{base_log}_null_shares.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "-u", "", "-p", "", "--pass-pol"], f"{base_log}_null_passpol.txt", dry_run, force)

        # ---- 3. Guest session ----
        self.run_command(["nxc", "smb", *targets, "-u", "doesnotexist", "-p", "", "--shares"], f"{base_log}_guest_shares.txt", dry_run, force)

        # NOTE: --users / --groups moved from SMB to LDAP in NetExec >= 1.3.0
        # (handled in scan_ldap below)

        if not self.username:
            return

        creds = self._get_creds_args()

        # ---- 4. Authenticated enumeration ----
        self.run_command(["nxc", "smb", *targets, *creds, "--shares"], f"{base_log}_user_shares.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--pass-pol"], f"{base_log}_user_passpol.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--smb-sessions"], f"{base_log}_user_sessions.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--loggedon-users"], f"{base_log}_loggedon_users.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--rid-brute", "4000"], f"{base_log}_ridbrute.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--disks"], f"{base_log}_disks.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, *creds, "--interfaces"], f"{base_log}_interfaces.txt", dry_run, force)

        for module in SMB_AUTH_MODULES:
            if self.opsec_safe and module in OPSEC_UNSAFE_MODULES:
                print(f"[opsec_safe] Skipping noisy module: {module}")
                continue
            self.run_command(["nxc", "smb", *targets, *creds, "-M", module], f"{base_log}_{module}.txt", dry_run, force)

        # ---- 5. DC specific modules ----
        dc_targets = [ip for ip in targets if self.is_dc(ip, inventory)]
        if dc_targets:
            # ldap-only modules need domain creds (no --local-auth on ldap)
            dc_ldap_creds = self._get_creds_args(ignore_domain=self.domain in ('local-auth', 'localauth'))
            for module in DC_MODULES:
                if self.opsec_safe and module in OPSEC_UNSAFE_MODULES:
                    print(f"[opsec_safe] Skipping noisy module: {module}")
                    continue
                proto = 'ldap' if module in DC_LDAP_MODULES else 'smb'
                mcreds = dc_ldap_creds if proto == 'ldap' else creds
                self.run_command(["nxc", proto, *dc_targets, *mcreds, "-M", module], f"{base_log}_dc_{module}.txt", dry_run, force)

    def scan_ldap(self, targets, dry_run, force=False):
        base_log = os.path.join(self.output_dir, "nxc_ldap")

        # ---- 1. Unauthenticated checks (work with null session) ----
        # LDAP signing / channel binding is now shown natively in the banner
        self.run_command(["nxc", "ldap", *targets], f"{base_log}_anon_banner.txt", dry_run, force)

        for module in LDAP_ANON_MODULES:
            self.run_command(["nxc", "ldap", *targets, "-M", module], f"{base_log}_anon_{module}.txt", dry_run, force)

        if not self.username:
            return

        creds = self._get_creds_args(ignore_domain=self.domain in ('local-auth', 'localauth'))

        # ---- 2. Domain user/group enumeration (moved here from SMB) ----
        self.run_command(["nxc", "ldap", *targets, *creds, "--users"], f"{base_log}_users.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--groups"], f"{base_log}_groups.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--computers"], f"{base_log}_computers.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--active-users"], f"{base_log}_active_users.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--admin-count"], f"{base_log}_admincount.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--dc-list"], f"{base_log}_dclist.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--get-sid"], f"{base_log}_getsid.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--find-delegation"], f"{base_log}_finddelegation.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--password-not-required"], f"{base_log}_passwordnotrequired.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--pso"], f"{base_log}_pso.txt", dry_run, force)

        # Kerberos attacks (hash output files) - loudly signatured (4769/RC4), opsec-gated
        if not self.opsec_safe:
            self.run_command(["nxc", "ldap", *targets, *creds, "--kerberoasting", f"{base_log}_kerberoast.txt"], f"{base_log}_kerberoasting_log.txt", dry_run, force)
            self.run_command(["nxc", "ldap", *targets, *creds, "--asreproast", f"{base_log}_asreproast.txt"], f"{base_log}_asreproast_log.txt", dry_run, force)

        # ---- 3. Authenticated modules ----
        for module in LDAP_AUTH_MODULES:
            if self.opsec_safe and module in OPSEC_UNSAFE_MODULES:
                print(f"[opsec_safe] Skipping noisy module: {module}")
                continue
            self.run_command(["nxc", "ldap", *targets, *creds, "-M", module], f"{base_log}_{module}.txt", dry_run, force)

    def scan_protocol(self, protocol, targets, dry_run, ignore_domain=False, force=False):
        if not self.username:
            return

        creds = self._get_creds_args(ignore_domain=ignore_domain)
        base_log = os.path.join(self.output_dir, f"nxc_{protocol}")
        self.run_command(["nxc", protocol, *targets, *creds], f"{base_log}_login.txt", dry_run, force)

        # MSSQL extra enumeration
        if protocol == 'mssql':
            modules = [
                "enum_logins",
                "enum_links",
                "mssql_cbt",
                "mssql_priv",
                "mssql_dumper",
            ]
            for module in modules:
                self.run_command(["nxc", "mssql", *targets, *creds, "-M", module], f"{base_log}_{module}.txt", dry_run, force)

        # WinRM extra enumeration (--wmi-query is an SMB flag in nxc 1.5.1)
        if protocol == 'winrm':
            self.run_command(["nxc", "smb", *targets, *creds, "--wmi-query", "SELECT * FROM Win32_ComputerSystem"], f"{base_log}_compsys.txt", dry_run, force)

        print(f"NetExec {protocol} phase complete.")
