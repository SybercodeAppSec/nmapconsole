import json
import os
import shlex
import signal
import subprocess
from .runner import fix_permissions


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
        with open(self.checkpoint_file, 'r') as f:
            return json.load(f)

    def _save_checkpoint(self):
        with open(self.checkpoint_file, 'w') as f:
            json.dump(self.checkpoint, f, indent=4)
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

        full_cmd = list(cmd_args) + ["--log", log_file]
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

            proc = subprocess.Popen(
                full_cmd,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
            )
            proc.wait(timeout=timeout_val)
            if os.path.exists(log_file):
                fix_permissions(log_file)
            self._mark_completed(scan_id)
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
        # Check for 445, 88, 389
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

        # LDAP (389)
        ldap_targets = self.get_targets_for_port(389)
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

        # FTP (21)
        ftp_targets = self.get_targets_for_port(21)
        if ftp_targets:
            self.scan_protocol('ftp', ftp_targets, dry_run, force=force)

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

        # Auth Types
        # Empty Auth
        self.run_command(["nxc", "smb", *targets, "--users"], f"{base_log}_empty_users.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "--groups"], f"{base_log}_empty_groups.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "--shares"], f"{base_log}_empty_shares.txt", dry_run, force)

        # Null Auth
        self.run_command(["nxc", "smb", *targets, "-u", "", "-p", "", "--users"], f"{base_log}_null_users.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "-u", "", "-p", "", "--groups"], f"{base_log}_null_groups.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "-u", "", "-p", "", "--shares"], f"{base_log}_null_shares.txt", dry_run, force)

        # Guest Auth
        self.run_command(["nxc", "smb", *targets, "-u", "doesnotexist", "-p", "", "--users"], f"{base_log}_guest_users.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "-u", "doesnotexist", "-p", "", "--groups"], f"{base_log}_guest_groups.txt", dry_run, force)
        self.run_command(["nxc", "smb", *targets, "-u", "doesnotexist", "-p", "", "--shares"], f"{base_log}_guest_shares.txt", dry_run, force)

        # User Auth (if creds provided)
        if self.username:
            creds = self._get_creds_args()

            self.run_command(["nxc", "smb", *targets, *creds, "--users"], f"{base_log}_user_users.txt", dry_run, force)
            self.run_command(["nxc", "smb", *targets, *creds, "--groups"], f"{base_log}_user_groups.txt", dry_run, force)
            self.run_command(["nxc", "smb", *targets, *creds, "--shares"], f"{base_log}_user_shares.txt", dry_run, force)

            # Extended Modules
            modules = [
                "enum_av", "enum_ca", "ioxidresolver", "ms17-010", "ntlm_reflection",
                "printnightmare", "remove-mic", "sccm-recon6", "smbghost", "spooler",
                "webdav", "aws-credentials", "timeroast"
            ]

            for module in modules:
                self.run_command(["nxc", "smb", *targets, *creds, "-M", module], f"{base_log}_{module}.txt", dry_run, force)

            # DC Specific Modules
            dc_targets = [ip for ip in targets if self.is_dc(ip, inventory)]
            if dc_targets:
                dc_modules = [
                    "gpp_privileges", "nopac", "zerologon", "gpp_autologin", "gpp_password"
                ]
                for module in dc_modules:
                    self.run_command(["nxc", "smb", *dc_targets, *creds, "-M", module], f"{base_log}_dc_{module}.txt", dry_run, force)

    def scan_ldap(self, targets, dry_run, force=False):
        if not self.username:
            return

        creds = self._get_creds_args()
        base_log = os.path.join(self.output_dir, "nxc_ldap")

        # Core Modules
        self.run_command(["nxc", "ldap", *targets, *creds, "--kerberoasting", f"{base_log}_kerberoasting.txt"], f"{base_log}_kerberoasting_log.txt", dry_run, force)
        self.run_command(["nxc", "ldap", *targets, *creds, "--asreproast", f"{base_log}_asreproast.txt"], f"{base_log}_asreproast_log.txt", dry_run, force)

        core_flags = [
            "--find-delegation", "--trusted-for-delegation", "--password-not-required",
            "--admin-count", "--dc-list", "--get-sid"
        ]

        for flag in core_flags:
            flag_name = flag.replace("--", "")
            self.run_command(["nxc", "ldap", *targets, *creds, flag], f"{base_log}_{flag_name}.txt", dry_run, force)

        # Extended Modules
        modules = [
            "adcs", "enum_trusts", "find-computer", "get-desc-users", "get-network",
            "get-unixUserPassword", "get-userPassword", "groupmembership", "laps",
            "ldap-checker", "maq", "obsolete", "pre2k", "pso", "sccm", "subnets",
            "user-desc", "whoami"
        ]

        for module in modules:
            self.run_command(["nxc", "ldap", *targets, *creds, "-M", module], f"{base_log}_{module}.txt", dry_run, force)

    def scan_protocol(self, protocol, targets, dry_run, ignore_domain=False, force=False):
        if not self.username:
            return

        creds = self._get_creds_args(ignore_domain=ignore_domain)
        base_log = os.path.join(self.output_dir, f"nxc_{protocol}")
        self.run_command(["nxc", protocol, *targets, *creds], f"{base_log}_login.txt", dry_run, force)
