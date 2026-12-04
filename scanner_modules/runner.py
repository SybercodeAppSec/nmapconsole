import json
import subprocess
import os
import time
import signal
import pwd
import grp

def fix_permissions(path):
    """
    Changes the ownership of the file or directory at 'path' to the user
    who invoked sudo (SUDO_UID/SUDO_GID), if those environment variables exist.
    """
    sudo_uid = os.environ.get('SUDO_UID')
    sudo_gid = os.environ.get('SUDO_GID')

    if sudo_uid and sudo_gid:
        try:
            uid = int(sudo_uid)
            gid = int(sudo_gid)
            
            # Change ownership of the path itself
            if os.path.exists(path):
                os.chown(path, uid, gid)
            
            # If it's a directory, recursively change ownership of contents
            if os.path.isdir(path):
                for root, dirs, files in os.walk(path):
                    for d in dirs:
                        os.chown(os.path.join(root, d), uid, gid)
                    for f in files:
                        os.chown(os.path.join(root, f), uid, gid)
                        
        except Exception as e:
            print(f"Warning: Failed to fix permissions for {path}: {e}")

class ScanRunner:
    def __init__(self, config_file='config.json', inventory_file='inventory.json', checkpoint_file='checkpoint.json'):
        self.config_file = config_file
        self.inventory_file = inventory_file
        self.checkpoint_file = checkpoint_file
        self.config = self._load_json(config_file)
        self.inventory = self._load_json(inventory_file)
        self.timeout = self.config.get('msf_timeout', 0) or 0
        self.checkpoint = self._load_checkpoint()
        # module path -> target protocol, from modules.json (may not exist; optional)
        mdb_path = self.config.get('modules_db', 'modules.json')
        if not os.path.isabs(mdb_path):
            mdb_path = os.path.join(os.path.dirname(self.config_file), mdb_path)
        mdb = self._load_json(mdb_path)
        self.module_protocols = {}
        for mods in mdb.values():
            for m in mods:
                if isinstance(m, dict) and m.get('info', {}).get('protocol'):
                    self.module_protocols[m['path']] = m['info']['protocol']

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
            # SIGQUIT mid-save or manual edit truncated the file; never block scans on resume state
            return {'completed_scans': []}
        if not isinstance(cp, dict) or 'completed_scans' not in cp:
            return {'completed_scans': []}
        return cp

    def _save_checkpoint(self):
        # atomic: Ctrl-B during a save must not leave a truncated checkpoint behind
        tmp = self.checkpoint_file + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(self.checkpoint, f, indent=4)
        os.replace(tmp, self.checkpoint_file)

    def _get_module_protocol(self, port, module_path):
        # Prefer the module's own target protocol from modules.json (authoritative,
        # resolves dual-listed ports like 53/161 that live in both tcp/udp port lists)
        proto = self.module_protocols.get(module_path)
        if proto:
            return proto
        if port in self.config.get('udp_ports', []):
            return 'udp'
        if port in self.config.get('tcp_ports', []):
            return 'tcp'

        # Fallback/Default
        return 'tcp'

    def run_scan(self, dry_run=False, timeout=None, force=False):
        # CLI --timeout overrides config msf_timeout when explicitly given
        if timeout is not None:
            self.timeout = timeout
        # Group IPs by port AND protocol
        # target_groups[port][protocol] = [ips]
        target_groups = {}
        
        for ip, protocols in self.inventory.items():
            # Handle both old format (list of ports) and new format (dict of protocols)
            if isinstance(protocols, list):
                # Old format: assume TCP for all
                for port in protocols:
                    if port not in target_groups:
                        target_groups[port] = {'tcp': [], 'udp': []}
                    target_groups[port]['tcp'].append(ip)
            elif isinstance(protocols, dict):
                # New format
                for proto, ports in protocols.items():
                    for port in ports:
                        if port not in target_groups:
                            target_groups[port] = {'tcp': [], 'udp': []}
                        if proto in target_groups[port]:
                            target_groups[port][proto].append(ip)

        # Iterate through ports and run modules
        for port in sorted(target_groups.keys()):
            port_str = str(port)
            if port_str not in self.config['modules']:
                # print(f"No modules configured for port {port}. Skipping.")
                continue

            modules = self.config['modules'][port_str]
            
            # For each module, determine its protocol and get relevant IPs
            for module_path in modules:
                module_proto = self._get_module_protocol(port, module_path)
                
                # Get IPs that have this port open on this protocol
                ips = target_groups[port].get(module_proto, [])
                
                if not ips:
                    continue

                scan_id = f"{port}:{module_path}"
                
                if scan_id in self.checkpoint['completed_scans'] and not force:
                    print(f"Skipping already completed scan: {scan_id}")
                    continue

                print(f"Running {module_path} on port {port} ({module_proto.upper()}) ({len(ips)} hosts)...")
                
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

                target_file = os.path.join(output_dir, f"targets_{port}_{module_proto}.txt")
                
                # Create target file
                if not dry_run:
                    with open(target_file, 'w') as f:
                        for ip in ips:
                            f.write(f"{ip}\n")
                
                # Construct MSF command
                output_file = os.path.join(output_dir, f"msf_results_{port}_{module_proto}_{module_path.replace('/', '_')}.txt")
                
                threads = self.config.get('threads', 25)
                
                msf_commands = [
                    f"use {module_path}",
                    f"spool {output_file}",
                    f"setg rhosts file:{target_file}",
                    f"setg threads {threads}",
                    f"setg RPORT {port}"
                ]

                # Apply custom options
                if 'module_options' in self.config and module_path in self.config['module_options']:
                    custom_opts = self.config['module_options'][module_path]
                    if isinstance(custom_opts, list):
                        msf_commands.extend(custom_opts)
                    elif isinstance(custom_opts, dict):
                        for opt, val in custom_opts.items():
                            msf_commands.append(f"set {opt} {val}")

                msf_commands.extend([
                    "options",
                    "run",
                    "spool off",
                    "exit -y"
                ])
                
                full_command = "; ".join(msf_commands)
                cmd = []
                if self.timeout > 0:
                    # --kill-after ensures children (listeners/sessions) are SIGKILLed too
                    cmd.extend(["timeout", "--kill-after=10", str(self.timeout)])
                
                cmd.extend(["msfconsole", "-qx", full_command])
                
                if dry_run:
                    print(f"Command: {' '.join(cmd)}")
                else:
                    # Run msfconsole in its own process group so that on a hang
                    # (e.g. VNC modules opening a listener/session on 5900 and
                    # blocking the console) we can kill the WHOLE group, not
                    # just the parent ruby process.
                    hard_timeout = self.timeout + 30 if self.timeout > 0 else None
                    proc = None
                    has_sigquit = hasattr(signal, 'SIGQUIT')
                    prev_sigquit = signal.getsignal(signal.SIGQUIT) if has_sigquit else None

                    def _on_sigquit(signum, frame):
                        self._kill_process_group(proc)
                        raise SystemExit(128 + signum)

                    def _on_term(signum, frame):
                        # SIGTERM/SIGHUP: detached msfconsole would otherwise orphan and
                        # keep spooling to the same results file as the resumed run
                        self._kill_process_group(proc)
                        raise SystemExit(128 + signum)

                    try:
                        if has_sigquit:
                            signal.signal(signal.SIGQUIT, _on_sigquit)
                        prev_term = signal.getsignal(signal.SIGTERM)
                        prev_hup = signal.getsignal(signal.SIGHUP) if hasattr(signal, 'SIGHUP') else None
                        signal.signal(signal.SIGTERM, _on_term)
                        if hasattr(signal, 'SIGHUP'):
                            signal.signal(signal.SIGHUP, _on_term)
                        proc = subprocess.Popen(
                            cmd,
                            stdin=subprocess.DEVNULL,
                            start_new_session=True,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT
                        )
                        proc.wait(timeout=hard_timeout)
                        if proc.returncode in (124, 137, -9) and self.timeout > 0:
                            # system timeout fired (module was killed by timeout)
                            print(f"Module {scan_id} hit timeout ({self.timeout}s), marked done to avoid re-run.")
                            if scan_id not in self.checkpoint['completed_scans']:
                                self.checkpoint['completed_scans'].append(scan_id)
                                self._save_checkpoint()
                        elif proc.returncode in (0, None):
                            if scan_id not in self.checkpoint['completed_scans']:
                                self.checkpoint['completed_scans'].append(scan_id)
                                self._save_checkpoint()
                        else:
                            print(f"Scan for {scan_id} exited with code {proc.returncode}; not marking checkpoint complete.")
                    except subprocess.TimeoutExpired:
                        print(f"Hard timeout expired for {scan_id}, killing process group...")
                        self._kill_process_group(proc)
                        if scan_id not in self.checkpoint['completed_scans']:
                            self.checkpoint['completed_scans'].append(scan_id)
                            self._save_checkpoint()
                    except KeyboardInterrupt:
                        print(f"\n[!] Skipping current module: {module_path}...")
                        self._kill_process_group(proc)
                        continue
                    except SystemExit:
                        raise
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

        print("Scan phase complete.")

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
