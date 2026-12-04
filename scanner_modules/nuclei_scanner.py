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

# Default template selection: the 7 useful http template dirs. Deliberately
# excludes fuzzing/dast (noise generators, out of scope for report-driven
# engagements) by construction: only these dirs are ever passed via -t.
# An explicit config['nuclei_templates'] replaces this list entirely.
DEFAULT_TEMPLATE_BASE = '/root/nuclei-templates/http'
DEFAULT_TEMPLATE_DIRS = ['cves', 'default-logins', 'exposed-panels', 'misconfigurations',
                         'vulnerabilities', 'exposures', 'iot']

# Targets per nuclei invocation: one checkpoint entry per batch, so a long run
# is resumable and progress is visible per batch.
NUCLEI_BATCH_SIZE = 100


class NucleiRunner:
    """Runs Nuclei templates against discovered HTTP/HTTPS targets from inventory.json."""

    def __init__(self, config_file='config.json', inventory_file='inventory.json', checkpoint_file='checkpoint.json'):
        self.config_file = config_file
        self.inventory_file = inventory_file
        self.checkpoint_file = checkpoint_file
        self.config = self._load_json(config_file)
        self.inventory = self._load_json(inventory_file)
        self.timeout = self.config.get('nuclei_timeout', 0) or 0
        self.opsec_safe = bool(self.config.get('opsec_safe', False))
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
        # normalize like runner/nmap: valid JSON of wrong shape must not crash the phase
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

    def _format_host_for_url(self, host):
        """Wrap bare IPv6 literals in brackets for RFC 3986 URLs."""
        if ':' in host and not host.startswith('['):
            return f"[{host}]"
        return host

    def _build_targets(self):
        """Build deduplicated target URLs from inventory.json open TCP ports."""
        raw_http = self.config.get('nuclei_http_ports')
        raw_https = self.config.get('nuclei_https_ports')
        raw_exclude = self.config.get('exclude_ips')

        http_ports = set(int(p) for p in (raw_http if raw_http is not None else DEFAULT_HTTP_PORTS))
        https_ports = set(int(p) for p in (raw_https if raw_https is not None else DEFAULT_HTTPS_PORTS))
        exclude_ips = set(raw_exclude or [])

        targets = []
        seen = set()

        for ip, protocols in self.inventory.items():
            if ip in exclude_ips:
                continue

            if isinstance(protocols, list):
                tcp_ports = protocols
            elif isinstance(protocols, dict):
                tcp_ports = protocols.get('tcp') or []
            else:
                continue

            host_part = self._format_host_for_url(ip)

            for port in tcp_ports:
                port_int = int(port)
                if port_int in https_ports:
                    url = f"https://{host_part}" if port_int == 443 else f"https://{host_part}:{port_int}"
                elif port_int in http_ports:
                    url = f"http://{host_part}" if port_int == 80 else f"http://{host_part}:{port_int}"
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

    def _template_args(self):
        """Resolve -t args: explicit config wins, else the 7 default http dirs."""
        raw = self.config.get('nuclei_templates')
        if isinstance(raw, list) and any(str(t).strip() for t in raw):
            return [str(t).strip() for t in raw if str(t).strip()]
        if isinstance(raw, str) and raw.strip():
            return [raw.strip()]
        return [f"{DEFAULT_TEMPLATE_BASE}/{d}" for d in DEFAULT_TEMPLATE_DIRS]

    def _build_command(self, target_file, output_file):
        cmd = ["nuclei", "-l", target_file, "-jsonl", "-o", output_file, "-nc", "-silent"]

        raw_sev = self.config.get('nuclei_severity')
        severities = self._format_list_opt(raw_sev if raw_sev is not None else DEFAULT_SEVERITIES)
        if severities:
            cmd.extend(["-severity", severities])

        templates = self._template_args()
        for t in templates:
            cmd.extend(["-t", t])

        tags = self._format_list_opt(self.config.get('nuclei_tags', ''))
        if tags:
            cmd.extend(["-tags", tags])

        exclude_tags = self._format_list_opt(self.config.get('nuclei_exclude_tags', ''))
        exclude_list = [t.strip() for t in exclude_tags.split(",") if t.strip()] if exclude_tags else []
        if self.opsec_safe:
            for noisy in ("dos", "fuzz", "intrusive"):
                if noisy not in exclude_list:
                    exclude_list.append(noisy)
            cmd.extend(["-duc", "-ni"])
        if exclude_list:
            cmd.extend(["-etags", ",".join(exclude_list)])

        rate_limit = self.config.get('nuclei_rate_limit')
        if rate_limit:
            cmd.extend(["-rl", str(int(rate_limit))])

        concurrency = self.config.get('nuclei_concurrency')
        if concurrency:
            cmd.extend(["-c", str(int(concurrency))])

        extra_args = self.config.get('nuclei_args')
        if isinstance(extra_args, list):
            cmd.extend(str(a) for a in extra_args if str(a).strip())
        elif isinstance(extra_args, str) and extra_args.strip():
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

    def _mark_completed(self, scan_id):
        if 'completed_scans' not in self.checkpoint:
            self.checkpoint['completed_scans'] = []
        if scan_id not in self.checkpoint['completed_scans']:
            self.checkpoint['completed_scans'].append(scan_id)
        self._save_checkpoint()

    def _count_batch_findings(self, output_dir, upto):
        n = 0
        for j in range(1, upto + 1):
            f = os.path.join(output_dir, f"nuclei_results_b{j}.jsonl")
            if os.path.exists(f):
                with open(f, 'r', errors='ignore') as fh:
                    n += sum(1 for line in fh if line.strip())
        return n

    def _fatal_stderr_line(self, stderr_output):
        for line in (stderr_output or '').splitlines():
            if 'FTL' in line or 'no templates' in line.lower():
                return line.strip()[:200]
        return ''

    def _warn_empty_output(self, scan_id, output_file, stderr_output):
        # rc said OK (or timed out) but nothing was written: a fatal like
        # "no templates provided" must be loud in the run log instead of
        # silently marked completed. A "<scan_id>:warn" note lands in the
        # checkpoint so the run is auditable afterwards.
        # Legitimate zero-result runs exit 0 and leave a 0-byte file, so a
        # 0-byte file is NOT a warning; a MISSING file (or fatal stderr) is.
        if os.path.exists(output_file):
            return
        fatal = self._fatal_stderr_line(stderr_output) or 'no stderr fatal line captured'
        print(f"[!] WARNING: {scan_id} produced no output file. "
              f"Likely fatal condition: {fatal}", flush=True)
        warn_id = f"{scan_id}:warn"
        completed = self.checkpoint.setdefault('completed_scans', [])
        if warn_id not in completed:
            completed.append(warn_id)
            self._save_checkpoint()

    def run_scan(self, dry_run=False, force=False):
        if not self.inventory:
            print("Inventory is empty or not found. Skipping Nuclei scan.")
            return

        targets = self._build_targets()
        if not targets:
            print("No HTTP/HTTPS targets found in inventory for Nuclei scan.")
            return

        completed = self.checkpoint.get('completed_scans', [])
        if 'nuclei:web' in completed and not force:
            # legacy single-invocation entry covers every target already
            print("Skipping already completed Nuclei scan: nuclei:web (legacy single-run entry)")
            return

        if not dry_run and not shutil.which("nuclei"):
            print("Error: 'nuclei' binary not found in PATH. Skipping Nuclei scan.")
            return

        base_output_dir = self.config.get('output_dir', 'scans')
        firm_name = self.config.get('firm_name', 'default')
        output_dir = os.path.join(base_output_dir, firm_name)

        batches = [targets[i:i + NUCLEI_BATCH_SIZE]
                   for i in range(0, len(targets), NUCLEI_BATCH_SIZE)]
        print(f"Running Nuclei against {len(targets)} target URLs in "
              f"{len(batches)} batch(es) of <= {NUCLEI_BATCH_SIZE}...", flush=True)

        for i, batch in enumerate(batches, 1):
            scan_id = f"nuclei:web:batch{i}"
            if scan_id in completed and not force:
                print(f"Skipping already completed Nuclei scan: {scan_id}", flush=True)
                continue

            if not dry_run and not os.path.exists(output_dir):
                os.makedirs(output_dir)
                fix_permissions(output_dir)

            target_file = os.path.join(output_dir, f"targets_nuclei_b{i}.txt")
            output_file = os.path.join(output_dir, f"nuclei_results_b{i}.jsonl")

            if not dry_run:
                if force and os.path.exists(output_file):
                    os.remove(output_file)
                with open(target_file, 'w') as f:
                    for url in batch:
                        f.write(f"{url}\n")
                fix_permissions(target_file)

            cmd = self._build_command(target_file, output_file)
            print(f"Running Nuclei batch {i}/{len(batches)} ({len(batch)} targets)...", flush=True)

            if dry_run:
                print(f"Command: {' '.join(shlex.quote(c) for c in cmd)}")
                continue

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
                # -o output files; kill the group on any fatal signal
                prev_term = signal.getsignal(signal.SIGTERM)
                prev_hup = signal.getsignal(signal.SIGHUP) if hasattr(signal, 'SIGHUP') else None
                signal.signal(signal.SIGTERM, _on_sigquit)
                if hasattr(signal, 'SIGHUP'):
                    signal.signal(signal.SIGHUP, _on_sigquit)

                proc = subprocess.Popen(
                    cmd,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors='replace'
                )
                _, stderr_output = proc.communicate(timeout=timeout_val)

                if os.path.exists(output_file):
                    fix_permissions(output_file)

                if proc.returncode == 0:
                    self._warn_empty_output(scan_id, output_file, stderr_output)
                    self._mark_completed(scan_id)
                elif proc.returncode in (124, 137, -9):
                    print(f"Nuclei batch {i} hit timeout ({self.timeout}s), "
                          f"killing process group and marking complete...", flush=True)
                    self._kill_process_group(proc)
                    self._warn_empty_output(scan_id, output_file, stderr_output)
                    self._mark_completed(scan_id)
                else:
                    print(f"Nuclei batch {i} failed with exit code {proc.returncode}; "
                          f"not marking checkpoint complete.", flush=True)
                    if stderr_output:
                        tail = "\n".join(stderr_output.strip().splitlines()[-10:])
                        if tail:
                            print(f"Nuclei stderr:\n{tail}")
            except subprocess.TimeoutExpired:
                print(f"Nuclei batch {i} hit timeout ({self.timeout}s), "
                      f"killing process group and marking complete...", flush=True)
                self._kill_process_group(proc)
                self._warn_empty_output(scan_id, output_file, '')
                self._mark_completed(scan_id)
            except KeyboardInterrupt:
                print("\n[!] Skipping Nuclei scan...", flush=True)
                self._kill_process_group(proc)
            except SystemExit:
                if os.path.exists(output_file):
                    fix_permissions(output_file)
                raise
            except Exception as e:
                print(f"An error occurred during Nuclei scan: {e}", flush=True)
                self._kill_process_group(proc)
            finally:
                if has_sigquit and prev_sigquit is not None:
                    signal.signal(signal.SIGQUIT, prev_sigquit)
                if prev_term is not None:
                    signal.signal(signal.SIGTERM, prev_term)
                if hasattr(signal, 'SIGHUP') and prev_hup is not None:
                    signal.signal(signal.SIGHUP, prev_hup)

            print(f"batch {i}/{len(batches)} done, "
                  f"{self._count_batch_findings(output_dir, i)} findings so far", flush=True)

        print("Nuclei scan phase complete.")
