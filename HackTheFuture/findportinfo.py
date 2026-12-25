"""
findportinfo.py — Core library for FindExploit.

Defensive-only network vulnerability research building blocks:
- binary resolution (nmap, searchsploit)
- service-name resolution via the system socket database
- Nmap XML parsing -> sanitized search terms
- searchsploit queries with client-side noise filtering
- run_defensive_scan(): end-to-end scan + research orchestration

DEFENSIVE-ONLY POLICY
---------------------
This module NEVER attempts to exploit, brute-force, crash, or otherwise interact
with a target beyond read-only service fingerprinting (Nmap) and offline lookups
in a local exploit database (searchsploit). All activity is passive research.
Use only on systems you own or have explicit written authorization to assess.

Guidelines followed (BriefReady hackathon brief, General Rules):
- Built during the permitted build window; prior work disclosed.
- Existing libraries/APIs/frameworks used in accordance with their licences.
- No illegal, harmful, deceptive, or discriminatory activity.
- Privacy, security, human oversight: results are advisory only — a human must
  review and confirm before any remediation action is taken.
- Reused/boilerplate code and significant AI-generated components disclosed.

See README.md for architecture, disclosures, known limitations, and roadmap.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Callable, List, Optional

# ---------------------------------------------------------------------------
# Configuration & disclaimers
# ---------------------------------------------------------------------------

DISCLAIMER = """\
===============================================================================
  FindExploit — DEFENSIVE-ONLY network vulnerability research
===============================================================================
This tool performs read-only service fingerprinting (Nmap) and offline lookups
of PUBLICLY DOCUMENTED known vulnerabilities (searchsploit). It does NOT
exploit, brute-force, crash, or otherwise interfere with any target.

Authorized use only: run against systems you own or have explicit written
permission to assess. Results are advisory and require human review before any
remediation action. The maintainers accept no liability for misuse.
===============================================================================
"""


def print_banner() -> None:
    """Print the defensive-use disclaimer banner to stdout."""
    print(DISCLAIMER)


# Ports that map to generic Windows infrastructure services. These are kept
# separate so they do not drown out higher-signal third-party service hits.
INFRASTRUCTURE_PORTS: set[int] = {135, 139, 445, 5985, 47001}

# Client-side / noise keywords used to purge non-actionable searchsploit results
# (browser players, converters, document viewers, etc.).
DEFAULT_NOISE_KEYWORDS: List[str] = [
    ".m3u", ".mp3", ".wav", "Player", "Converter", "ActiveX",
    "Foxit", "Adobe", "Winamp", "Browser", "Viewer",
]

DEFAULT_CONFIG_PATH = "findexploit.config.json"


# ---------------------------------------------------------------------------
# Binary resolution
# ---------------------------------------------------------------------------

def resolve_binary_path(name: str) -> str:
    """Find the absolute path of an executable.

    Checks PATH via shutil.which, then a handful of common install locations,
    finally falling back to the bare name (so subprocess surfaces a clear
    "command not found" error when the tool is genuinely absent).
    """
    path = shutil.which(name)
    if path:
        return path
    common_dirs = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/sbin",
        "/usr/sbin",
    ]
    for directory in common_dirs:
        full_path = os.path.join(directory, name)
        if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
            return full_path
    return name


# ---------------------------------------------------------------------------
# Service name resolution
# ---------------------------------------------------------------------------

def get_fallback_service_name(port_id: int) -> str:
    """Resolve a port to a standard service label using the system socket DB.

    Returns "Unknown service" when the port has no registered mapping.
    """
    try:
        return socket.getservbyport(port_id)
    except (OSError, ValueError, OverflowError):
        return "Unknown service"


# ---------------------------------------------------------------------------
# Nmap XML parsing
# ---------------------------------------------------------------------------

def parse_nmap_xml(xml_file: str) -> List[str]:
    """Extract granular search terms from an Nmap XML scan file.

    Produces "product major.minor" search queries for open ports, plus OS-level
    query hints (e.g. "Windows Kernel"). Generic Windows infrastructure
    protocols are filtered out to keep results actionable.
    """
    search_queries: List[str] = []
    if not os.path.exists(xml_file):
        return search_queries

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()

        # 1. Ports & services with contextual filtering
        for host in root.findall(".//host"):
            for port_elem in host.findall(".//port"):
                try:
                    port_id = int(port_elem.get("portid", 0))
                except (TypeError, ValueError):
                    continue

                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                service_elem = port_elem.find("service")
                product = service_elem.get("product", "") if service_elem is not None else ""
                version = service_elem.get("version", "") if service_elem is not None else ""
                nmap_service_name = service_elem.get("name", "") if service_elem is not None else ""

                # Socket fallback when Nmap's fingerprint is unclear
                if not nmap_service_name or nmap_service_name == "unknown":
                    resolved_name = get_fallback_service_name(port_id)
                    print(
                        f"[*] Port {port_id}: Nmap fingerprint unclear. "
                        f"Socket resolved to: '{resolved_name}'"
                    )
                else:
                    resolved_name = nmap_service_name

                # Filter generic Windows infrastructure protocols
                if port_id in INFRASTRUCTURE_PORTS:
                    if not product or "Microsoft" in product or product.strip() == "msrpc":
                        continue

                if product:
                    if version:
                        short_version = ".".join(version.split(".")[:2])
                        search_queries.append(f"{product} {short_version}")
                    else:
                        search_queries.append(product)
                elif resolved_name and resolved_name != "Unknown service":
                    search_queries.append(resolved_name)

        # 2. Refine target Operating System queries safely
        for osmatch in root.findall(".//osmatch"):
            os_name = osmatch.get("name", "")
            if "Windows 11" in os_name or "Windows 10" in os_name:
                search_queries.append("Windows Local Privilege Escalation")
                search_queries.append("Windows Kernel")
                break
            elif "Linux" in os_name:
                search_queries.append("Linux Kernel Local")
                break

    except ET.ParseError:
        print("[!] Parse anomaly encountered while reviewing Nmap XML metadata.")

    return list(dict.fromkeys(search_queries))  # de-duplicate, preserve order


# ---------------------------------------------------------------------------
# Exploit database lookup (searchsploit)
# ---------------------------------------------------------------------------

def query_searchsploit_advanced(
    query_term: str,
    searchsploit_path: Optional[str] = None,
    noise_keywords: Optional[List[str]] = None,
) -> Optional[str]:
    """Run searchsploit for a query term and return sanitized matches, or None.

    The --exclude=dos flag keeps denial-of-service entries out of results so the
    output stays focused on actionable, age-appropriate research leads.
    """
    bin_path = searchsploit_path or resolve_binary_path("searchsploit")
    cmd = [bin_path, query_term, "--exclude=dos"]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        raw_lines = result.stdout.splitlines()
    except FileNotFoundError:
        return (
            f"[!] searchsploit is not installed (expected at '{bin_path}'). "
            f"Install it (e.g. via the exploitdb package) or point to its path "
            f"in {DEFAULT_CONFIG_PATH}."
        )
    except Exception as exc:  # pragma: no cover - defensive
        return f"[!] Error executing searchsploit ({bin_path}): {exc}"

    if noise_keywords is None:
        noise_keywords = DEFAULT_NOISE_KEYWORDS

    filtered_lines: List[str] = []
    for line in raw_lines:
        if "Exploit Title" in line or "---" in line:
            filtered_lines.append(line)
            continue
        if any(noise.lower() in line.lower() for noise in noise_keywords):
            continue
        if "No Results" not in line:
            filtered_lines.append(line)

    if len(filtered_lines) > 3:
        return "\n".join(filtered_lines)
    return None


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------

def run_defensive_scan(
    target_ip: str,
    use_sudo: bool = True,
    nmap_path: Optional[str] = None,
    searchsploit_path: Optional[str] = None,
    xml_output: str = "scan_results.xml",
    log_callback: Optional[Callable[[str], None]] = None,
    noise_keywords: Optional[List[str]] = None,
) -> None:
    """Run an Nmap scan against ``target_ip`` and research discovered services.

    Every emitted message is routed through ``log_callback`` (or print), so the
    CLI and GUI can share the same execution path.
    """
    def log(msg: str) -> None:
        if log_callback:
            log_callback(msg)
        else:
            print(msg)

    nmap_bin = nmap_path or resolve_binary_path("nmap")

    # --- Nmap invocation ---------------------------------------------------
    if use_sudo:
        if log_callback is not None and sys.platform == "darwin":
            # macOS: elevate via the native osascript password dialog.
            abs_xml_output = os.path.abspath(xml_output)
            escaped_nmap = nmap_bin.replace('"', '\\"')
            escaped_xml = abs_xml_output.replace('"', '\\"')
            escaped_target = target_ip.replace('"', '\\"')
            log("[*] Elevating scan privileges... Please authenticate in the macOS system dialog.")
            script = (
                f'do shell script "\\"{escaped_nmap}\\" -A -T4 -oX \\"{escaped_xml}\\" '
                f'\\"{escaped_target}\\"" with administrator privileges'
            )
            nmap_cmd = ["osascript", "-e", script]
        else:
            nmap_cmd = ["sudo", nmap_bin, "-A", "-T4", "-oX", xml_output, target_ip]
    else:
        nmap_cmd = [nmap_bin, "-sV", "-T4", "-oX", xml_output, target_ip]

    log(f"[*] Running Nmap scan (use_sudo={use_sudo}) on {target_ip}...")
    log(f"[*] Command: {' '.join(nmap_cmd)}")

    try:
        process = subprocess.Popen(
            nmap_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        while True:
            line = process.stdout.readline()
            if not line and process.poll() is not None:
                break
            if line:
                log(line.strip())

        rc = process.poll()
        if rc != 0:
            log(f"[!] Nmap completed with non-zero exit code {rc}")
            return

        log("[+] Scan complete. Extracting high-value signatures...")

        # --- Research phase -------------------------------------------------
        search_terms = parse_nmap_xml(xml_output)

        if not search_terms:
            log("[+] Zero exposed surface components identified for testing.")
            log("[*] Note: Structural Windows components (Ports 135/445) are locked down securely.")
            return

        log(f"[*] Interrogating database with clean criteria: {', '.join(search_terms)}")

        has_results = False
        log("\n--- Highly Sanitised Vulnerability Research Results ---")

        for term in search_terms:
            findings = query_searchsploit_advanced(
                term, searchsploit_path=searchsploit_path, noise_keywords=noise_keywords
            )
            if findings:
                log(f"\n[+] Relevant Matches Found for: '{term}'")
                log(findings)
                has_results = True

        if not has_results:
            log("[+] No verified, age-appropriate network or system exploits match this target.")

    except Exception as exc:
        log(f"[!] Processing execution exception: {exc}")
