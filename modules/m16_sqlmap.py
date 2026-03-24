#!/usr/bin/env python3
"""Module 16 : SQL Injection - sqlmap."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url, ask_yes_no
from config import TIMEOUT_VERY_LONG


REQUIRED_TOOLS = ["sqlmap"]


def run(target, output_dir, options=None):
    """Lance sqlmap pour détecter les injections SQL."""
    print_section("Module 16 : SQL Injection (sqlmap)")
    url = get_base_url(target)
    results = {"module": "sqlmap", "target": target, "findings": []}

    # sqlmap nécessite une URL avec paramètres ou une URL à crawler
    test_url = (options or {}).get("sqlmap_url")

    if not test_url:
        print_status("info", "sqlmap nécessite une URL avec paramètres.")
        print_status("info", f"Exemple: {url}/page.php?id=1")
        print()
        try:
            test_url = input(f"  URL à tester (vide pour crawler {url}): ").strip()
        except (EOFError, KeyboardInterrupt):
            test_url = ""

    if test_url:
        # Test URL spécifique
        print_status("run", f"sqlmap: {test_url}")
        stdout, stderr, rc = run_command(
            [
                "sqlmap", "-u", test_url,
                "--batch", "--random-agent",
                "--level", "2", "--risk", "2",
                "--output-dir", output_dir,
                "--threads", "5",
            ],
            timeout=TIMEOUT_VERY_LONG
        )
    else:
        # Mode crawl
        print_status("run", f"sqlmap crawl: {url}")
        stdout, stderr, rc = run_command(
            [
                "sqlmap", "-u", url,
                "--batch", "--random-agent",
                "--crawl=3", "--forms",
                "--level", "1", "--risk", "1",
                "--output-dir", output_dir,
                "--threads", "5",
            ],
            timeout=TIMEOUT_VERY_LONG
        )

    if rc == 0 or stdout:
        results["raw_output"] = stdout

        for line in stdout.splitlines():
            line_s = line.strip()
            if "is vulnerable" in line_s.lower() or "injectable" in line_s.lower():
                print_finding("critical", line_s)
                results["findings"].append({"type": "critical", "detail": line_s})
            elif "parameter" in line_s.lower() and "might be" in line_s.lower():
                print_finding("high", line_s)
                results["findings"].append({"type": "high", "detail": line_s})
            elif "Type:" in line_s and ("boolean" in line_s.lower() or "time" in line_s.lower()
                                        or "union" in line_s.lower() or "error" in line_s.lower()):
                print_finding("high", line_s)
                results["findings"].append({"type": "high", "detail": line_s})
            elif "available databases" in line_s.lower():
                print_finding("critical", line_s)

        if not results["findings"]:
            print_status("ok", "Aucune injection SQL détectée")
    else:
        print_status("error", f"sqlmap échoué: {stderr[:200]}")

    save_module_output(output_dir, "m16_sqlmap", results)
    return results
