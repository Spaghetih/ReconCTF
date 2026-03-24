#!/usr/bin/env python3
"""Module 8 : Directory Fuzzing - ffuf."""

import json
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["ffuf"]

# Wordlists SecLists par défaut (Kali)
DEFAULT_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
]

FALLBACK_WORDLIST = "/usr/share/wordlists/dirb/common.txt"


def _get_wordlist():
    """Retourne la première wordlist disponible."""
    import os
    for wl in DEFAULT_WORDLISTS:
        if os.path.exists(wl):
            return wl
    return FALLBACK_WORDLIST


def run(target, output_dir, options=None):
    """Lance le fuzzing de répertoires avec ffuf."""
    print_section("Module 8 : Directory Fuzzing (ffuf)")
    url = get_base_url(target)
    results = {"module": "fuzzing", "target": target, "found": [], "findings": []}

    wordlist = (options or {}).get("wordlist") or _get_wordlist()
    ffuf_output = f"{output_dir}/ffuf.json"

    print_status("run", f"ffuf: {url}/FUZZ")
    print_status("info", f"Wordlist: {wordlist}")

    stdout, stderr, rc = run_command(
        [
            "ffuf",
            "-u", f"{url}/FUZZ",
            "-w", wordlist,
            "-mc", "200,204,301,302,307,401,403,405",
            "-ac",  # Auto-calibrage
            "-t", "50",
            "-o", ffuf_output,
            "-of", "json",
            "-s",  # Silent
        ],
        timeout=TIMEOUT_LONG
    )

    # Parser les résultats JSON
    try:
        with open(ffuf_output, "r") as f:
            ffuf_data = json.load(f)

        for entry in ffuf_data.get("results", []):
            path = entry.get("input", {}).get("FUZZ", "")
            status = entry.get("status", 0)
            size = entry.get("length", 0)
            words = entry.get("words", 0)

            severity = "info"
            if status in (200, 204):
                severity = "info"
            elif status in (301, 302, 307):
                severity = "info"
            elif status == 403:
                severity = "low"
            elif status == 401:
                severity = "medium"

            result_entry = {
                "path": f"/{path}",
                "status": status,
                "size": size,
                "words": words
            }
            results["found"].append(result_entry)
            print_finding(severity, f"/{path:<40} [Status: {status}, Size: {size}]")
            results["findings"].append({
                "type": severity,
                "detail": f"/{path} [Status: {status}, Size: {size}]"
            })

        print_status("ok", f"{len(results['found'])} chemins trouvés")

    except (FileNotFoundError, json.JSONDecodeError):
        print_status("warn", "Pas de résultats ffuf ou parse échoué")
        if stdout:
            results["raw_output"] = stdout

    # Extensions courantes
    print_status("run", "Fuzzing extensions sensibles...")
    exts = "php,bak,old,txt,sql,zip,tar.gz,log,conf,xml,json,yml,yaml,env,swp"
    stdout, stderr, rc = run_command(
        [
            "ffuf",
            "-u", f"{url}/FUZZ",
            "-w", wordlist,
            "-e", f".{exts.replace(',', ',.')}",
            "-mc", "200,204,301,302,403",
            "-ac", "-t", "50", "-s",
        ],
        timeout=TIMEOUT_LONG
    )
    if stdout:
        for line in stdout.strip().splitlines():
            if line.strip():
                print_finding("info", f"Extension: {line.strip()}")

    save_module_output(output_dir, "m08_fuzzing", results)
    return results
