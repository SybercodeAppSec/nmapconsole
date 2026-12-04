# Network Vulnerability Scanner Walkthrough

This script automates network vulnerability scanning using `nmap`, `metasploit-framework`, `netexec`, and `nuclei`.

## Prerequisites
-   Python 3
-   `nmap` installed and in PATH
-   `msfconsole` installed and in PATH (or provide path to directory)
-   `nxc` (NetExec >= 1.3.0) and `nuclei` installed and in PATH (optional engines)

## Usage

The script `vuln_scanner.py` has 8 subcommands: `analyze`, `init`, `serve`, `discovery`, `scan`, `report`, `export`, `generateconfig`. Run the first five in that order — `init` regenerates `config.json` from `default.conf`/module DB and would discard module selections made in `serve`, so always `init` before `serve`.

### 1. Analyze
Analyzes the Metasploit directory to build a database of safe auxiliary modules.

```bash
# Standard analysis (filters unsafe/auth modules)
./vuln_scanner.py analyze --msf-path /path/to/msfconsole --format html --output modules.html

# Full analysis (include all modules)
./vuln_scanner.py analyze --full --format html --output modules.html
```
*   **Output**: `modules.html` (Interactive HTML report) or `modules.json`
*   **Console Output**: Lists modules skipped due to missing `RPORT` definition.
*   **Port 0**: Modules that don't target a specific network port (e.g., local exploits, file format, client-side, network spoofing) are grouped under **Port 0**.
*   Port inference: directory segments (`/smb/`, `/http/`) win over filename keywords; the filename is only a fallback.

### 2. Serve (Interactive Mode)
Hosts the HTML report and allows interactive configuration.

```bash
./vuln_scanner.py serve --port 8001 --html modules.html --config config.json
```
*   Binds to `127.0.0.1` only (loopback; not reachable from the network).
*   Open `http://localhost:8001` in your browser.
*   **New UI Features**:
    *   **Bootstrap 5 Interface**: Professional, responsive layout.
    *   **Dashboard Stats**: View total ports, modules, and selected count in the navbar.
    *   **External Links**: Quick access to Google Search and InfoSecMatter for module details.
    *   **Search**: Filter modules by name/description in the sidebar.
    *   **Syntax Highlighting**: Ruby code highlighting with Prism.js.
    *   **Real-time Config**: Select modules to update `config.json` instantly.
*   The `/config` API accepts only module paths present in `modules.json` and never serves `password` values from the config.

### 3. Init
Initializes the scan configuration for a specific target.

```bash
./vuln_scanner.py init --firm "MyFirm" --subnet "192.168.1.0/24" --type all
```
*   `--type` accepts `tcp`, `udp`, `tcp,udp`, or `all`.
*   **Output**: `config.json`

### 4. Discovery
Runs `nmap` to discover open ports on the subnet.

```bash
./vuln_scanner.py discovery
```
*   **Output**: `scans/<firm>/nmap_scan_tcp.{xml,nmap,gnmap}`, `scans/<firm>/nmap_scan_udp.{xml,nmap,gnmap}` (when UDP ports are configured), `inventory.json`
*   **Note**: Use `--dry-run` to see the command without executing.
*   Scan-type flags (`-sS`, `-sT`, `-sU`, `-p`) in `nmap_args` are stripped (and `-p`'s port spec dropped); discovery hardcodes its own split TCP/UDP scans.

### 5. Scan
Runs Metasploit auxiliary modules, NetExec checks, and Nuclei templates against the discovered targets.

```bash
./vuln_scanner.py scan [--timeout 600] [--dry-run] [--force]
```
*   Engines come from the config's `scan_engine` key (`init` sets it, default.conf preferred); there is no `--engines` flag.
*   **Output**: `msf_results_*.txt`, `nxc_*.txt` scan logs, `nuclei_results.jsonl`, `checkpoint.json`
*   **Features**:
    *   Resumable: Skips already completed scans if interrupted (`--force` re-runs them).
    *   Parallel: msfconsole runs with the config's `threads` value (`setg threads <threads>`, default 25).
    *   Safe: Only runs auxiliary modules (no exploits/DoS).
    *   Unauthenticated: Filters out modules that require credentials or sessions.
    *   **Hang-proof**: Each msfconsole/nmap/nxc/nuclei process runs in its own process group with a hard timeout. If a module opens a listener and blocks (e.g. old VNC capture modules on 5900), the whole group is killed and the scan continues. This script remaps the tty keys: **Ctrl+C sends SIGQUIT** (kills the whole group), **Ctrl+B skips the current step** (SIGINT to the current module only). Timed-out scans are marked complete so they are not retried; crashed scans are NOT marked, so they retry on the next run.
    *   `analyze` now also excludes `auxiliary/server/*` (capture) modules which bind ports instead of scanning them.

#### Custom Module Options
You can define custom options for specific modules in `config.json`. This is useful for setting required parameters like `VERSION`, `THREADS`, or specific credentials.

Example `config.json` snippet:
```json
"module_options": {
    "auxiliary/scanner/snmp/snmp_login": {
        "VERSION": "ALL",
        "COMMUNITY": "public"
    },
    "auxiliary/scanner/redis/redis_login": [
        "setg --clear pass_file",
        "setg anonymous_login true",
        "setg blank_passwords true"
    ]
}
```
*   **Key-Value Pair**: Generates `set KEY VALUE`.
*   **List**: Injects raw commands directly (useful for `setg`, `--clear`, or specific ordering).

#### Multiple Subnets
You can specify multiple subnets in `config.json` by using a list of strings:
```json
"subnet": [
    "192.168.1.0/24",
    "10.0.0.0/8"
]
```
Alternatively, you can provide a file containing a list of subnets (one per line) to the `init` command:
`./vuln_scanner.py init --subnet subnets.txt ...`

#### Configurable Nmap Arguments
You can customize the Nmap arguments used during discovery by adding `nmap_args` to `config.json`:
```json
"nmap_args": "-n -vvv -T4 --top-ports 1000",
"threads": 50
```
Scan-type flags and port specs (`-sS`, `-sT`, `-sU`, `-p <ports>`) are ignored — discovery sets those itself.

#### UDP Support and Split Scanning
The scanner automatically detects UDP modules and separates ports into `tcp_ports` and `udp_ports` in `config.json`.
The `discovery` command executes two separate Nmap scans:
1.  **TCP Scan**: `nmap -sS -p <tcp_ports> ...`
2.  **UDP Scan**: `nmap -sU -p <udp_ports> ...`

The results are merged into `inventory.json`, which tracks protocols per host:
```json
"192.168.1.10": {
    "tcp": [80, 443],
    "udp": [161]
}
```
The `scan` command then ensures that modules are only executed against ports with the matching protocol (e.g., `snmp_login` only runs on UDP 161).

#### Automatic Self-Exclusion
The `init` command automatically detects the local machine's IP addresses and adds them to `exclude_ips` in `config.json`.
These IPs are passed to Nmap using the `--exclude` flag to prevent the scanner from scanning itself.

### 6. Report
Generates the HTML findings report from scan output.

```bash
./vuln_scanner.py report [--firm "MyFirm"] [--all] [--output scan_report.html]
```
*   **Output**: `scan_report_<firm>.html` in the current directory. `--output` is honored only with `--firm`; under `--all` it is ignored (unlike `export`, which suffixes `_<firm>`).

### 7. Export (PwnDoc-NG)
Exports findings in PwnDoc-NG `create_finding` JSON format for the SyberTürk report template.

```bash
./vuln_scanner.py export [--firm "MyFirm"] [--output pwndoc_findings.json]
```
*   **Output**: omitting `--output` writes `scans/<firm>/pwndoc_findings.json` (one payload per finding group); an explicit `--output` writes to that path in the current directory, suffixed `_<firm>` when exporting all firms.
*   Info-severity findings are excluded; each payload carries `title`, `priority` (PwnDoc 1-4), `cvssv3`, `vulnType`, HTML `description`/`observation`/`remediation`/`poc`, CVE `references`, `scope`, and the five finding-level `customFields` (`isetkisi`, `kokneden`, `erisimnoktasi`, `kullaniciprofili`, `basari_durumu`) as `{customField, text}` entries matching the fork API.
*   Upload each payload with `POST /api/audits/{audit_id}/findings`; acceptance oracle: `GET /api/audits/{audit_id}/generate` must return a docx containing the finding titles.

### 8. Generateconfig
Writes `default.conf` from an existing `config.json` (default `--input config.json`), stripping firm-specific fields (`firm_name`, `subnet`, `exclude_ips`, `scan_type`) **and credentials** (`username`, `password`, `domain` — never copied into the reusable template), while keeping port lists and module selections. A later `init` prefers this `default.conf` over the module DB, so the generateconfig → init round-trip preserves selections across firms.

```bash
./vuln_scanner.py generateconfig
```

## Files
-   `scanner_modules/`: Python modules for each mode.
-   `modules.json`: Database of MSF modules.
-   `config.json`: Scan configuration.
-   `inventory.json`: Discovered hosts and ports.
-   `checkpoint.json`: Scan progress tracking.

## Nuclei Engine

Add `nuclei` to `scan_engine` in `config.json` (e.g., `"msfconsole,nmap,nxc,nuclei"`) to run Nuclei templates against HTTP/HTTPS ports discovered in `inventory.json`.

*   **Output**: `scans/<firm_name>/targets_nuclei.txt`, `scans/<firm_name>/nuclei_results.jsonl` (automatically parsed by `report` and `export`).
*   **OPSEC Safe**: When `opsec_safe: true`, `dos`, `fuzz`, and `intrusive` tags are automatically excluded (`-etags`).
*   **Optional Config Keys**:
    *   `nuclei_timeout`: timeout in seconds (default `0`, unlimited).
    *   `nuclei_severity`: severities to scan (default `["critical", "high", "medium"]`).
    *   `nuclei_templates`: specific template path(s) (`-t`).
    *   `nuclei_tags` / `nuclei_exclude_tags`: include/exclude tags (`-tags` / `-etags`).
    *   `nuclei_http_ports` / `nuclei_https_ports`: override default HTTP/HTTPS port lists.
    *   `nuclei_rate_limit` / `nuclei_concurrency`: `-rl` / `-c`.
    *   `nuclei_args`: extra CLI flags.

## NetExec (nxc) Engine

The `nxc` engine targets **NetExec >= 1.3.0** (tested with 1.5.1, pipx install `git+https://github.com/Pennyw0rth/NetExec`).

Modern NetExec changes handled automatically:
*   `--users` / `--groups` / `--computers` domain enumeration moved from **SMB to LDAP** and now run via `nxc ldap`.
*   Removed modules (`ntlm_reflection`, `dfscoerce`, `petitpotam`, `printerbug`, `shadowcoerce`, `efsr_spray`) are replaced by `enum_cve` / `coerce_plus`.
*   `ldap-checker` info (LDAP signing/channel binding) is now shown in the plain `nxc ldap` banner output.
*   `enum_trusts` replaced by `--dc-list`, `pso` module replaced by the `--pso` flag.

Flow:
*   **Anonymous** (no creds): SMB shares/pass-pol/sessions/relay-list + `enum_ca`, `enum_cve`, `coerce_plus`, `ioxidresolver`, `smbghost`, `spooler`, `webdav`; LDAP banner + null-session-friendly modules (`adcs`, `maq`, `subnets`, `user-desc`, ...).
*   **Null/Guest sessions**: `-u '' -p ''` and `-u 'doesnotexist' -p ''` share enumeration.
*   **Authenticated** (`username`/`password`/`domain` in config): SMB shares, sessions, loggedon-users, rid-brute, disks, interfaces + vuln modules; LDAP full domain enum (`--users`, `--groups`, `--dc-list`, `--find-delegation`, `--kerberoasting`, `--asreproast`, `--pso`, ...).
*   **DC-only modules** (targets detected via 445+88+389): `zerologon`, `nopac`, `gpp_password`, `gpp_autologin`, `gpp_privileges` via `nxc smb`; `badsuccessor`, `dump-computers` via `nxc ldap` (ldap-only in nxc 1.5.1).
*   `resetnightmare` (CVE-2026-27912) is intentionally excluded: it actively resets account passwords and requires explicit `TARGET`/`NEW_PASSWORD`/`UPN_*` options — run it manually through `module_options` when intended.

Config keys:
*   `nxc_threads`: parallel threads for nxc (default: falls back to `threads`, else 100).
*   `opsec_safe: true` skips noisy/attack modules (zerologon, timeroast, pre2k, nopac, badsuccessor) and the Kerberos hash-dumping flags (`--kerberoasting`, `--asreproast`).
