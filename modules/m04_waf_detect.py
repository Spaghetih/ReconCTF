#!/usr/bin/env python3
"""Module 4 : WAF Detection - Détection de WAF."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["wafw00f"]


def run(target, output_dir, options=None):
    """Détecte la présence d'un WAF."""
    print_section("Module 4 : WAF Detection")
    url = get_base_url(target)
    results = {"module": "waf_detect", "target": target, "findings": []}

    print_status("run", f"Scan WAF: {url}")
    stdout, stderr, rc = run_command(
        ["wafw00f", url, "-a"],
        timeout=TIMEOUT_MEDIUM
    )

    if rc == 0:
        results["raw_output"] = stdout
        for line in stdout.splitlines():
            line_stripped = line.strip()
            if "is behind" in line_stripped:
                print_finding("info", line_stripped)
                results["waf_detected"] = True
                results["findings"].append({"type": "info", "detail": line_stripped})
            elif "No WAF" in line_stripped:
                print_finding("info", "Aucun WAF détecté")
                results["waf_detected"] = False
                results["findings"].append({"type": "info", "detail": "Aucun WAF détecté"})
    else:
        print_status("error", f"wafw00f échoué: {stderr[:100]}")

    save_module_output(output_dir, "m04_waf_detect", results)
    return results
