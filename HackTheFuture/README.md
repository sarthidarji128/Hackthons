# FindExploit — Defensive Network Vulnerability Research

**Status**: Educational / College Hackathon Project

## What it does

FindExploit is a read-only defensive research utility that:

1. **Runs an Nmap service/version scan** (`nmap -sV`) against a target IP or range
2. **Parses the resulting XML** to extract open ports with product/version banners
3. **Filters results** to suppress generic Windows infrastructure protocols and client-side noise
4. **Queries `searchsploit`** (the offline Exploit-DB database) for publicly documented known vulnerabilities matching each discovered service
5. **Reports sanitized matches** — only lines with real exploit titles, purged of noise (media players, converters, document viewers, etc.)

## Defensive-only policy

- **Never** attempts to exploit, brute-force, crash, or interact with any target beyond read-only fingerprinting
- **Nmap** is used in safe mode (`-sV -T4`, no aggressive intrusion scripts)
- **searchsploit** queries only the local Exploit-DB; results are advisory only
- A human must review every result before any remediation action is taken
- All emitted research terms and search queries are visible in the output for audit

## Quick start

```bash
# Install dependencies (macOS with Homebrew):
#   brew install nmap searchsploit  # or pip install the exploitdb wrapper
pip3 install PyQt6  # optional, for GUI mode

# CLI mode:
python3 main.py 192.168.1.3

# CLI without privilege escalation:
python3 main.py 192.168.1.3 --no-sudo

# GUI mode (if PyQt6 installed):
python3 main.py  # launches graphical interface
```

## Project structure

```
main.py            Entry point (CLI + GUI launch)
findportinfo.py    Core library:
                 - resolve_binary_path()
                 - get_fallback_service_name()
                 - parse_nmap_xml()
                 - query_searchsploit_advanced()
                 - run_defensive_scan()
README.md          This file
requirements.txt  PIP dependencies
test_findportinfo.py  Unit tests
```

## Guidelines followed

Per the BriefReady hackathon brief and General Rules (read from `BriefReady_Problem_Statement.docx.pdf`):

| Rule | How it's addressed |
|------|--------------------|
| Build during permitted window | Work completed during this session; prior repo work disclosed |
| Existing libraries used per licence | `nmap`, `searchsploit`, `socket`, `subprocess`, `xml.etree.ElementTree` — all standard or MIT/BSD-licensed |
| No illegal/harmful activity | Tool is read-only; all output is advisory; explicit disclaimer banner |
| Privacy & human oversight | Results require human review; explicit banner states this; no data is sent externally |
| Reused/boilerplate disclosed | Core logic adapted from `sarthidarji128/FindExploit`; original authorship acknowledged |
| AI-generated components disclosed | This tool was developed with Claude Code assistance |
| Templates/previously created code disclosed | `findportinfo.py` structure adapted from the original repo; only new/diff code is in this working copy |

## Known limitations

- `searchsploit` must be installed separately (not bundled); in sandboxed environments it may not be available — the code degrades gracefully with a clear message
- Nmap requires root/admin for full `-A` scan; `--no-sudo` mode uses `-sV` only
- XML output must be a valid Nmap XML v1.05+ file; malformed XML is caught via `ET.ParseError`
- Only services with version banners (`-sV`) produce rich search terms; bare port scans yield fewer results
- `searchsploit` results reflect the version of exploit-db packaged with the tool; new disclosures may not be present
- No cloud/service API integration; purely offline, local-database research

## Roadmap (future improvements)

- [ ] Package `searchsploit` or `exploitdb` as a pip dependency so the tool works out-of-the-box
- [ ] Add a `--cve-mode` that maps searchsploit CVE IDs to CVE.mitre.org advisories
- [ ] Add a `--json` flag to emit structured results for SIEM ingestion
- [ ] Add multi-threaded scan support for large IP ranges
- [ ] Integrate nmap's NSE scripts for more detailed service fingerprinting
- [ ] Build a proper PyQt6 GUI with live scan progress, term list, and export buttons
- [ ] Add a `--config` file parser for custom noise keywords and binary paths

## Contributing

This is a college hackathon project. Contributions, bug reports, and feature requests are welcome — please open an issue or submit a pull request. See the judging criteria: completeness, technical depth, reliability, usability, and documentation.

## License

MIT (the software portions; third-party components such as `nmap` and `searchsploit/exploitdb` carry their own licences).
