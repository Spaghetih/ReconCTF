#!/usr/bin/env python3
"""Module 9 : Nuclei - Scan CVE automatisé."""

import json
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_VERY_LONG


REQUIRED_TOOLS = ["nuclei"]


def run(target, output_dir, options=None):
    """Lance un scan Nuclei."""
    print_section("Module 9 : CVE Scan (Nuclei)")
    url = get_base_url(target)
    results = {"module": "nuclei", "target": target, "vulnerabilities": [], "findings": []}

    nuclei_output = f"{output_dir}/nuclei.json"

    print_status("run", f"Nuclei scan: {url}")
    print_status("info", "Cela peut prendre plusieurs minutes...")

    stdout, stderr, rc = run_command(
        [
            "nuclei",
            "-u", url,
            "-severity", "info,low,medium,high,critical",
            "-json-export", nuclei_output,
            "-silent",
            "-nc",  # No color
        ],
        timeout=TIMEOUT_VERY_LONG
    )

    if rc == 0 or stdout:
        results["raw_output"] = stdout

        # Parser la sortie ligne par ligne (JSONL)
        try:
            with open(nuclei_output, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        vuln = {
                            "template_id": entry.get("template-id", ""),
                            "name": entry.get("info", {}).get("name", ""),
                            "severity": entry.get("info", {}).get("severity", "info"),
                            "matched_at": entry.get("matched-at", ""),
                            "description": entry.get("info", {}).get("description", ""),
                        }
                        results["vulnerabilities"].append(vuln)

                        sev = vuln["severity"].lower()
                        print_finding(sev, f"[{vuln['template_id']}] {vuln['name']} -> {vuln['matched_at']}")
                        results["findings"].append({
                            "type": sev,
                            "detail": f"[{vuln['template_id']}] {vuln['name']}"
                        })
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            # Fallback: parse stdout
            for line in stdout.splitlines():
                if line.strip():
                    print_finding("info", line.strip())

        print_status("ok", f"{len(results['vulnerabilities'])} vulnérabilité(s) trouvée(s)")
    else:
        print_status("error", f"Nuclei échoué: {stderr[:200]}")

    save_module_output(output_dir, "m09_nuclei", results)
    return results
