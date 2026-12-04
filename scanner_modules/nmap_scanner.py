import json
import subprocess
import os
import time
import signal
from .runner import fix_permissions

# NSE scripts that brute-force or spray credentials; skipped when opsec_safe
NSE_OPSEC_UNSAFE = {
    'ipmi-brute', 'snmp-brute', 'mysql-enum', 'http-default-accounts',
    'rtsp-url-brute', 'http-iis-short-name-brute', 'ssh-auth-methods',
    'smtp-open-relay',
}

class NmapRunner:
    def __init__(self, config_file='config.json', inventory_file='inventory.json', checkpoint_file='checkpoint.json'):
        self.config_file = config_file
        self.inventory_file = inventory_file
        self.checkpoint_file = checkpoint_file
        self.config = self._load_json(config_file)
        self.inventory = self._load_json(inventory_file)
        # per-phase ceiling: 600s unless the config sets nmap_timeout explicitly
        # (explicit 0 = disabled)
        _nt = self.config.get('nmap_timeout')
        self.timeout = 600 if _nt is None else (int(_nt) or 0)
        self.checkpoint = self._load_checkpoint()

    def _load_json(self, path):
        if not os.path.exists(path):
            return {}
        with open(path, 'r') as f:
            return json.load(f)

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

    def run_scan(self, dry_run=False, force=False):
        # Group IPs by port AND protocol
        target_groups = {}
        
        for ip, protocols in self.inventory.items():
            if isinstance(protocols, dict):
                for proto, ports in protocols.items():
                    for port in ports:
                        if port not in target_groups:
                            target_groups[port] = {'tcp': [], 'udp': []}
                        if proto in target_groups[port]:
                            target_groups[port][proto].append(ip)

        # Iterate through ports in modules_nmap
        modules_nmap = self.config.get('modules_nmap', {})
        if not modules_nmap:
            print("No NSE modules configured (modules_nmap is empty).")
            return

        # Slow scripts (long-hanging probes like http-slowloris-check) are
        # excluded unless explicitly re-included via config: set
        # "nse_slow_scripts": [] to disable the exclusion list entirely.
        slow_scripts = self.config.get('nse_slow_scripts')
        if slow_scripts is None:
            slow_scripts = ['http-slowloris-check']
        slow_scripts = set(slow_scripts)
        modules_nmap = {
            port_str: [s for s in scripts if s not in slow_scripts]
            for port_str, scripts in modules_nmap.items()
        }
        modules_nmap = {p: s for p, s in modules_nmap.items() if s}

        # Flatten into an ordered phase plan so progress can be printed per phase
        plan = []
        for port_str, scripts in modules_nmap.items():
            port = int(port_str)
            protocols_to_scan = []
            if port in target_groups:
                if target_groups[port]['tcp']:
                    protocols_to_scan.append('tcp')
                if target_groups[port]['udp']:
                    protocols_to_scan.append('udp')
            for proto in protocols_to_scan:
                ips = target_groups[port][proto]
                if ips:
                    plan.append((port, proto, ips, scripts))
        phase_total = len(plan)

        for phase_idx, (port, proto, ips, scripts) in enumerate(plan, 1):
            print(f"NSE phase {phase_idx}/{phase_total}: port {port} "
                  f"({proto.upper()}, {len(ips)} hosts, {len(scripts)} scripts)", flush=True)
                # OPSEC gate: drop brute-force-class scripts when opsec_safe
                if self.config.get('opsec_safe'):
                    scripts = [s for s in scripts if s not in NSE_OPSEC_UNSAFE]
                    if not scripts:
                        continue

                # Prepare scripts argument
                script_arg = ",".join(scripts)
                
                scan_id = f"nmap_nse:{port}:{proto}:{script_arg}"
                if scan_id in self.checkpoint['completed_scans'] and not force:
                    print(f"Skipping already completed NSE scan: {scan_id}")
                    continue

                print(f"Running NSE scripts for port {port} ({proto.upper()}) on {len(ips)} hosts...")
                
                base_output_dir = self.config.get('output_dir', 'scans')
                firm_name = self.config.get('firm_name', 'default')
                output_dir = os.path.join(base_output_dir, firm_name)
                
                if not dry_run:
                    if not os.path.exists(base_output_dir):
                        os.makedirs(base_output_dir)
                        fix_permissions(base_output_dir)
                    if not os.path.exists(output_dir):
                        os.makedirs(output_dir)
                        fix_permissions(output_dir)

                target_file = os.path.join(output_dir, f"targets_nse_{port}_{proto}.txt")
                
                if not dry_run:
                    with open(target_file, 'w') as f:
                        for ip in ips:
                            f.write(f"{ip}\n")
                    fix_permissions(target_file)

                # Build Nmap command
                # nmap -p <port> --script <scripts> -iL <target_file> -oA <output> <nmap_args>
                
                output_base = os.path.join(output_dir, f"nmap_nse_{port}_{proto}")
                
                cmd = []
                if self.timeout > 0:
                    # --kill-after ensures hung NSE children are SIGKILLed too (timeout exits 124 either way)
                    cmd.extend(["timeout", "--kill-after=10", str(self.timeout)])
                
                cmd.append("nmap")
                
                # Protocol flag
                if proto == 'udp':
                    cmd.append("-sU")
                else:
                    cmd.append("-sS") # or -sT depending on needs, but -sS is standard
                
                cmd.extend(["-p", str(port)])
                cmd.extend(["--script", script_arg])
                cmd.extend(["-iL", target_file])
                cmd.extend(["-oA", output_base])
                
                # Add custom nmap args (scan-type/port flags stripped; those are set above)
                nmap_args = self.config.get('nmap_args', '')
                if nmap_args:
                    skip_next = False
                    for arg in nmap_args.split():
                        if skip_next:
                            skip_next = False
                            continue
                        # attached forms (-p1-100, -sS) carry the value inline and
                        # must go too: nmap rejects a second -p ("Only 1 -p allowed")
                        if arg in ['-sS', '-sT', '-sU', '-p'] or arg.startswith(('-p', '-sS', '-sT', '-sU')):
                            if arg == '-p':
                                skip_next = True
                            continue
                        cmd.append(arg)
                
                # Add exclusions
                if 'exclude_ips' in self.config and self.config['exclude_ips']:
                    cmd.append("--exclude")
                    cmd.append(",".join(self.config['exclude_ips']))

                if dry_run:
                    print(f"Command: {' '.join(cmd)}")
                else:
                    # Own process group so a hanging NSE script (or a module
                    # opening a listener) can be killed entirely on timeout.
                    hard_timeout = self.timeout + 30 if self.timeout > 0 else None
                    proc = None
                    has_sigquit = hasattr(signal, 'SIGQUIT')
                    prev_sigquit = signal.getsignal(signal.SIGQUIT) if has_sigquit else None

                    def _on_sigquit(signum, frame):
                        self._kill_process_group(proc)
                        raise SystemExit(128 + signum)

                    try:
                        if has_sigquit:
                            signal.signal(signal.SIGQUIT, _on_sigquit)
                        # detached children orphan on TERM/HUP and keep writing
                        # the same -oA files; kill the group on any fatal signal
                        prev_term = signal.getsignal(signal.SIGTERM)
                        prev_hup = signal.getsignal(signal.SIGHUP) if hasattr(signal, 'SIGHUP') else None
                        signal.signal(signal.SIGTERM, _on_sigquit)
                        if hasattr(signal, 'SIGHUP'):
                            signal.signal(signal.SIGHUP, _on_sigquit)
                        proc = subprocess.Popen(
                            cmd,
                            stdin=subprocess.DEVNULL,
                            start_new_session=True,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT
                        )
                        proc.wait(timeout=hard_timeout)
                        if proc.returncode in (124, 137, -9) and self.timeout > 0:
                            print(f"NSE scan for port {port} hit timeout ({self.timeout}s), marked done to avoid re-run.")
                            if scan_id not in self.checkpoint['completed_scans']:
                                self.checkpoint['completed_scans'].append(scan_id)
                                self._save_checkpoint()
                        elif proc.returncode in (0, None):
                            if scan_id not in self.checkpoint['completed_scans']:
                                self.checkpoint['completed_scans'].append(scan_id)
                                self._save_checkpoint()
                        else:
                            print(f"NSE scan for port {port} exited with code {proc.returncode}; not marking checkpoint complete.")
                        # Fix permissions for generated files (xml, nmap, gnmap)
                        fix_permissions(output_dir)
                    except KeyboardInterrupt:
                        print(f"\n[!] Skipping current Nmap scan...")
                        self._kill_process_group(proc)
                        continue
                    except SystemExit:
                        fix_permissions(output_dir)
                        raise
                    except subprocess.TimeoutExpired:
                        print(f"Hard timeout expired for {scan_id}, killing process group...")
                        self._kill_process_group(proc)
                        if scan_id not in self.checkpoint['completed_scans']:
                            self.checkpoint['completed_scans'].append(scan_id)
                            self._save_checkpoint()
                    except Exception as e:
                        print(f"An error occurred: {e}")
                        self._kill_process_group(proc)
                    finally:
                        if has_sigquit and prev_sigquit is not None:
                            signal.signal(signal.SIGQUIT, prev_sigquit)
                        if prev_term is not None:
                            signal.signal(signal.SIGTERM, prev_term)
                        if hasattr(signal, 'SIGHUP') and prev_hup is not None:
                            signal.signal(signal.SIGHUP, prev_hup)

        print("NSE scan phase complete.")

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
