#!/usr/bin/env python3
"""Module 7 : Nikto - Scan de vulnérabilités web."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["nikto"]


def run(target, output_dir, options=None):
    """Lance un scan Nikto."""
    print_section("Module 7 : Vulnérabilités Web (Nikto)")
    url = get_base_url(target)
    results = {"module": "nikto", "target": target, "findings": []}

    nikto_output = f"{output_dir}/nikto.txt"
    print_status("run", f"Nikto scan: {url}")
    stdout, stderr, rc = run_command(
        ["nikto", "-h", url, "-output", nikto_output, "-Format", "txt", "-nointeractive"],
        timeout=TIMEOUT_LONG
    )

    if rc == 0 or stdout:
        results["raw_output"] = stdout
        for line in stdout.splitlines():
            line_s = line.strip()
            if line_s.startswith("+ ") and ":" in line_s:
                # Classifier la sévérité
                severity = "info"
                if any(w in line_s.lower() for w in ["vulnerability", "vuln", "xss", "injection", "rce"]):
                    severity = "high"
                elif any(w in line_s.lower() for w in ["outdated", "deprecated", "insecure"]):
                    severity = "medium"
                elif any(w in line_s.lower() for w in ["directory listing", "backup", "config"]):
                    severity = "medium"

                print_finding(severity, line_s[2:])
                results["findings"].append({"type": severity, "detail": line_s[2:]})
    else:
        print_status("error", f"Nikto échoué: {stderr[:200]}")

    save_module_output(output_dir, "m07_nikto", results)
    return results
