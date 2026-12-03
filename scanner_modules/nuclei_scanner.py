import json
import os
import shlex
import shutil
import signal
import subprocess
from .runner import fix_permissions


DEFAULT_HTTP_PORTS = [80, 8000, 8008, 8080, 8081, 8088, 8888, 3000, 5000, 7001, 9000, 9090, 9200]
DEFAULT_HTTPS_PORTS = [443, 4443, 8443, 9443, 10443]
DEFAULT_SEVERITIES = ["critical", "high", "medium"]


class NucleiRunner:
    """Runs Nuclei templates against discovered web/network targets from inventory.json."""

    def __init__(self, config_file='config.json', inventory_file='inventory.json', checkpoint_file='checkpoint.json'):
        self.config_file = config_file
        self.inventory_file = inventory_file
        self.checkpoint_file = checkpoint_file
        self.config = self._load_json(config_file)
        self.inventory = self._load_json(inventory_file)
        self.timeout = self.config.get('nuclei_timeout', 0)
        self.opsec_safe = self.config.get('opsec_safe', False)
        self.checkpoint = self._load_checkpoint()

    def _load_json(self, path):
        if not os.path.exists(path):
            return {}
        with open(path, 'r') as f:
            return json.load(f)

    def _load_checkpoint(self):
        if not os.path.exists(self.checkpoint_file):
            return {'completed_scans': []}
        with open(self.checkpoint_file, 'r') as f:
            return json.load(f)

    def _save_checkpoint(self):
        with open(self.checkpoint_file, 'w') as f:
            json.dump(self.checkpoint, f, indent=4)
        fix_permissions(self.checkpoint_file)

    def _build_targets(self):
        """Build deduplicated target URLs from inventory.json open TCP ports."""
        http_ports = set(int(p) for p in self.config.get('nuclei_http_ports', DEFAULT_HTTP_PORTS))
        https_ports = set(int(p) for p in self.config.get('nuclei_https_ports', DEFAULT_HTTPS_PORTS))
        exclude_ips = set(self.config.get('exclude_ips', []))

        targets = []
        seen = set()

        for ip, protocols in self.inventory.items():
            if ip in exclude_ips:
                continue

            if isinstance(protocols, list):
                tcp_ports = protocols
            elif isinstance(protocols, dict):
                tcp_ports = protocols.get('tcp', [])
            else:
                continue

            for port in tcp_ports:
                port_int = int(port)
                if port_int in https_ports:
                    url = f"https://{ip}" if port_int == 443 else f"https://{ip}:{port_int}"
                elif port_int in http_ports:
                    url = f"http://{ip}" if port_int == 80 else f"http://{ip}:{port_int}"
                else:
                    continue

                if url not in seen:
                    seen.add(url)
                    targets.append(url)

        return sorted(targets)

    def _format_list_opt(self, value):
        if isinstance(value, list):
            return ",".join(str(v).strip() for v in value if str(v).strip())
        if isinstance(value, str):
            return value.strip()
        return ""

    def _build_command(self, target_file, output_file):
        cmd = ["nuclei", "-l", target_file, "-jsonl", "-o", output_file, "-nc", "-silent"]

        severities = self._format_list_opt(self.config.get('nuclei_severity', DEFAULT_SEVERITIES))
        if severities:
            cmd.extend(["-severity", severities])

        templates = self.config.get('nuclei_templates')
        if isinstance(templates, list):
            for t in templates:
                if str(t).strip():
                    cmd.extend(["-t", str(t).strip()])
        elif isinstance(templates, str) and templates.strip():
            cmd.extend(["-t", templates.strip()])

        tags = self._format_list_opt(self.config.get('nuclei_tags', ''))
        if tags:
            cmd.extend(["-tags", tags])

        exclude_tags = self._format_list_opt(self.config.get('nuclei_exclude_tags', ''))
        exclude_list = [t.strip() for t in exclude_tags.split(",") if t.strip()] if exclude_tags else []
        if self.opsec_safe:
            for noisy in ("dos", "fuzz", "intrusive"):
                if noisy not in exclude_list:
                    exclude_list.append(noisy)
        if exclude_list:
            cmd.extend(["-etags", ",".join(exclude_list)])

        rate_limit = self.config.get('nuclei_rate_limit')
        if rate_limit:
            cmd.extend(["-rl", str(int(rate_limit))])

        concurrency = self.config.get('nuclei_concurrency')
        if concurrency:
            cmd.extend(["-c", str(int(concurrency))])

        extra_args = self.config.get('nuclei_args', '')
        if extra_args:
            cmd.extend(shlex.split(extra_args))

        return cmd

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

    def run_scan(self, dry_run=False, force=False):
        if not self.inventory:
            print("Inventory is empty or not found. Skipping Nuclei scan.")
            return

        targets = self._build_targets()
        if not targets:
            print("No HTTP/HTTPS targets found in inventory for Nuclei scan.")
            return

        scan_id = "nuclei:web"
        if scan_id in self.checkpoint.get('completed_scans', []) and not force:
            print(f"Skipping already completed Nuclei scan: {scan_id}")
            return

        if not dry_run and not shutil.which("nuclei"):
            print("Error: 'nuclei' binary not found in PATH. Skipping Nuclei scan.")
            return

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

        target_file = os.path.join(output_dir, "targets_nuclei.txt")
        output_file = os.path.join(output_dir, "nuclei_results.jsonl")

        if not dry_run:
            with open(target_file, 'w') as f:
                for url in targets:
                    f.write(f"{url}\n")
            fix_permissions(target_file)

        cmd = self._build_command(target_file, output_file)
        print(f"Running Nuclei against {len(targets)} target URLs...")

        if dry_run:
            print(f"Command: {' '.join(shlex.quote(c) for c in cmd)}")
            return

        timeout_val = self.timeout if self.timeout and self.timeout > 0 else None
        proc = None
        try:
            proc = subprocess.Popen(
                cmd,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.STDOUT
            )
            proc.wait(timeout=timeout_val)
            if proc.returncode not in (0, None):
                print(f"Nuclei scan exited with code {proc.returncode}")

            if os.path.exists(output_file):
                fix_permissions(output_file)

            if 'completed_scans' not in self.checkpoint:
                self.checkpoint['completed_scans'] = []
            if scan_id not in self.checkpoint['completed_scans']:
                self.checkpoint['completed_scans'].append(scan_id)
            self._save_checkpoint()
        except subprocess.TimeoutExpired:
            print(f"Nuclei scan hit timeout ({self.timeout}s), killing process group and marking complete...")
            self._kill_process_group(proc)
            if os.path.exists(output_file):
                fix_permissions(output_file)
            if 'completed_scans' not in self.checkpoint:
                self.checkpoint['completed_scans'] = []
            if scan_id not in self.checkpoint['completed_scans']:
                self.checkpoint['completed_scans'].append(scan_id)
            self._save_checkpoint()
        except KeyboardInterrupt:
            print("\n[!] Skipping Nuclei scan...")
            self._kill_process_group(proc)
        except Exception as e:
            print(f"An error occurred during Nuclei scan: {e}")
            self._kill_process_group(proc)

        print("Nuclei scan phase complete.")
