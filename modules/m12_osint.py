#!/usr/bin/env python3
"""Module 12 : OSINT - theHarvester."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["theHarvester"]


def run(target, output_dir, options=None):
    """Lance theHarvester pour la collecte OSINT."""
    print_section("Module 12 : OSINT (theHarvester)")
    results = {"module": "osint", "target": target, "emails": [], "hosts": [], "findings": []}

    sources = "anubis,baidu,bevigil,bing,brave,certspotter,crtsh,dnsdumpster,duckduckgo,hackertarget,otx,rapiddns,subdomaincenter,threatminer,urlscan,yahoo"

    print_status("run", f"theHarvester: {target}")
    stdout, stderr, rc = run_command(
        ["theHarvester", "-d", target, "-b", sources, "-f", f"{output_dir}/harvester"],
        timeout=TIMEOUT_LONG
    )

    if rc == 0 or stdout:
        results["raw_output"] = stdout
        section = None
        for line in stdout.splitlines():
            line_s = line.strip()
            if "Emails found" in line_s:
                section = "emails"
                continue
            elif "Hosts found" in line_s:
                section = "hosts"
                continue
            elif "IPs found" in line_s:
                section = "ips"
                continue
            elif line_s.startswith("[*]") or line_s.startswith("---"):
                continue

            if section == "emails" and "@" in line_s:
                results["emails"].append(line_s)
                print_finding("info", f"Email: {line_s}")
                results["findings"].append({"type": "info", "detail": f"Email: {line_s}"})
            elif section == "hosts" and line_s and "." in line_s:
                results["hosts"].append(line_s)
                print_finding("info", f"Host: {line_s}")
                results["findings"].append({"type": "info", "detail": f"Host: {line_s}"})

        print_status("ok", f"{len(results['emails'])} email(s), {len(results['hosts'])} host(s)")
    else:
        print_status("error", f"theHarvester échoué: {stderr[:200]}")

    save_module_output(output_dir, "m12_osint", results)
    return results
