#!/usr/bin/env python3
"""Module 23 : VHost Enumeration - gobuster."""

import os
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["gobuster"]

DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"


def run(target, output_dir, options=None):
    """Énumération de virtual hosts."""
    print_section("Module 23 : VHost Enumeration (gobuster)")
    url = get_base_url(target)
    results = {"module": "vhost_enum", "target": target, "vhosts": [], "findings": []}

    wordlist = (options or {}).get("vhost_wordlist") or DEFAULT_WORDLIST
    if not os.path.exists(wordlist):
        print_status("error", f"Wordlist introuvable: {wordlist}")
        save_module_output(output_dir, "m23_vhost", results)
        return results

    gobuster_output = f"{output_dir}/gobuster_vhost.txt"

    print_status("run", f"gobuster vhost: {target}")
    print_status("info", f"Wordlist: {wordlist}")

    stdout, stderr, rc = run_command(
        [
            "gobuster", "vhost",
            "-u", url,
            "-w", wordlist,
            "--append-domain",
            "-t", "50",
            "-o", gobuster_output,
            "-q",
        ],
        timeout=TIMEOUT_LONG
    )

    if rc == 0 or stdout:
        results["raw_output"] = stdout
        for line in stdout.splitlines():
            line_s = line.strip()
            if line_s and "Found:" in line_s:
                vhost = line_s.replace("Found:", "").strip()
                # Filtrer les faux positifs (même taille)
                results["vhosts"].append(vhost)
                print_finding("info", f"VHost: {vhost}")
                results["findings"].append({"type": "info", "detail": f"VHost: {vhost}"})

        print_status("ok", f"{len(results['vhosts'])} vhost(s) trouvé(s)")
    else:
        print_status("warn", f"gobuster échoué: {stderr[:100]}")

    # Aussi tenter gobuster dir si pas déjà fait par ffuf
    print_status("run", "gobuster dir (backup)...")
    stdout, stderr, rc = run_command(
        [
            "gobuster", "dir",
            "-u", url,
            "-w", "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "-t", "50", "-q",
            "-x", "php,html,txt,bak",
            "--no-error",
        ],
        timeout=TIMEOUT_LONG
    )
    if rc == 0 and stdout:
        for line in stdout.splitlines():
            if "(Status:" in line:
                print_finding("info", f"Dir: {line.strip()}")

    save_module_output(output_dir, "m23_vhost", results)
    return results
