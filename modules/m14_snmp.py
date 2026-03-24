#!/usr/bin/env python3
"""Module 14 : SNMP Enumeration - snmpwalk."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["snmpwalk"]


def run(target, output_dir, options=None):
    """Énumération SNMP."""
    print_section("Module 14 : SNMP Enumeration")
    results = {"module": "snmp_enum", "target": target, "findings": []}

    # Vérifier port 161
    print_status("run", "Vérification port SNMP (161/udp)...")
    stdout, _, rc = run_command(
        ["nmap", "-sU", "-p", "161", "--open", "-Pn", target],
        timeout=30
    )
    if "161" not in (stdout or "") or "open" not in (stdout or ""):
        print_status("info", "Port SNMP (161/udp) fermé. Module ignoré.")
        results["snmp_open"] = False
        save_module_output(output_dir, "m14_snmp", results)
        return results

    results["snmp_open"] = True
    communities = ["public", "private", "community", "manager"]

    for community in communities:
        print_status("run", f"snmpwalk community '{community}'...")
        stdout, stderr, rc = run_command(
            ["snmpwalk", "-v2c", "-c", community, target],
            timeout=TIMEOUT_MEDIUM
        )

        if rc == 0 and stdout and "Timeout" not in stdout:
            print_finding("high", f"Community string valide: '{community}'")
            results["findings"].append({
                "type": "high",
                "detail": f"SNMP community string: {community}"
            })
            results[f"community_{community}"] = stdout[:5000]

            # Extraire infos intéressantes
            for line in stdout.splitlines()[:50]:
                if any(k in line for k in ["sysDescr", "sysName", "sysContact", "sysLocation"]):
                    print_finding("info", line.strip())
                    results["findings"].append({"type": "info", "detail": line.strip()})
            break

    if not results["findings"]:
        print_status("ok", "Aucune community string standard trouvée")

    save_module_output(output_dir, "m14_snmp", results)
    return results
