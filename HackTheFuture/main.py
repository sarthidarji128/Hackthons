"""
FindExploit — Defensive Network Vulnerability Research Tool
=============================================================

Entry point for the FindExploit defensive research utility.

DEFENSIVE-ONLY POLICY
---------------------
This tool NEVER attempts to exploit, brute-force, crash, or otherwise interact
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

Core scanning logic lives in findportinfo.py. See README.md for architecture,
disclosures, known limitations, and roadmap.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from findportinfo import (
    INFRASTRUCTURE_PORTS,
    DEFAULT_NOISE_KEYWORDS,
    resolve_binary_path,
    get_fallback_service_name,
    parse_nmap_xml,
    query_searchsploit_advanced,
    run_defensive_scan,
)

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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 main.py",
        description="Defensive network vulnerability research tool (read-only).",
        epilog=(
            "Use only on systems you own or are authorized to assess. "
            "Results are advisory and require human review."
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target IP or range to scan (e.g. 192.168.1.3).",
    )
    parser.add_argument(
        "--no-sudo",
        action="store_true",
        help="Run Nmap without privilege escalation (less privileged scan).",
    )
    parser.add_argument(
        "--xml",
        default="scan_results.xml",
        help="Path for the Nmap XML output file (default: scan_results.xml).",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    return parser


def launch_cli(target: str, use_sudo: bool, xml_output: str) -> int:
    """Run the tool as a read-only defensive CLI scan."""
    run_defensive_scan(target, use_sudo=use_sudo, xml_output=xml_output)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.target:
        parser.print_help()
        print("\n[!] A target IP or range is required.")
        return 1

    if "--no-banner" not in (argv or sys.argv[1:]):
        print_banner()

    use_sudo = "--no-sudo" not in (argv or sys.argv[1:])
    return launch_cli(args.target, use_sudo=use_sudo, xml_output=args.xml)


if __name__ == "__main__":
    try:
        import PyQt6  # noqa: F401

        from gui import launch_gui

        launch_gui()
    except ImportError:
        print("[*] PyQt6 is not installed. Running in CLI mode.")
        print("[*] (Hint: Run 'pip3 install PyQt6' for a modern graphical interface)")
        sys.exit(main())
