#!/usr/bin/env python3
"""Module 1 : DNS & WHOIS - WHOIS, DNS records, zone transfer."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["whois", "dig"]


def run(target, output_dir, options=None):
    """Lance la reconnaissance DNS et WHOIS."""
    print_section("Module 1 : DNS & WHOIS")
    results = {"module": "dns_whois", "target": target, "findings": []}

    # --- WHOIS ---
    print_status("run", "Requête WHOIS...")
    stdout, stderr, rc = run_command(["whois", target], timeout=TIMEOUT_MEDIUM)
    if rc == 0 and stdout:
        results["whois"] = stdout
        # Extraction infos clés
        for line in stdout.splitlines():
            line_lower = line.lower()
            for key in ["registrar:", "creation date:", "expiration date:", "name server:", "org:", "organization:"]:
                if key in line_lower:
                    print_finding("info", line.strip())
                    results["findings"].append({"type": "info", "detail": line.strip()})
    else:
        print_status("warn", f"WHOIS échoué: {stderr[:100]}")

    # --- DNS Records ---
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV", "PTR", "CAA"]
    results["dns_records"] = {}

    for rtype in record_types:
        print_status("run", f"DNS {rtype} records...")
        stdout, stderr, rc = run_command(
            ["dig", "+noall", "+answer", target, rtype],
            timeout=TIMEOUT_MEDIUM
        )
        if rc == 0 and stdout.strip():
            records = [l.strip() for l in stdout.strip().splitlines() if l.strip()]
            results["dns_records"][rtype] = records
            for r in records:
                print_finding("info", f"{rtype}: {r}")
                results["findings"].append({"type": "info", "detail": f"DNS {rtype}: {r}"})

    # --- Zone Transfer (AXFR) ---
    print_status("run", "Tentative de zone transfer (AXFR)...")
    # Récupérer les NS
    stdout, stderr, rc = run_command(
        ["dig", "+short", "NS", target],
        timeout=TIMEOUT_MEDIUM
    )
    if rc == 0 and stdout.strip():
        nameservers = [ns.strip().rstrip('.') for ns in stdout.strip().splitlines() if ns.strip()]
        for ns in nameservers:
            print_status("run", f"  AXFR via {ns}...")
            stdout, stderr, rc = run_command(
                ["dig", f"@{ns}", target, "AXFR"],
                timeout=TIMEOUT_MEDIUM
            )
            if rc == 0 and "XFR size" in stdout:
                print_finding("high", f"Zone transfer possible via {ns} !")
                results["zone_transfer"] = {"ns": ns, "data": stdout}
                results["findings"].append({
                    "type": "high",
                    "detail": f"Zone transfer (AXFR) possible via {ns}"
                })
                break
        else:
            print_status("ok", "Zone transfer refusé (normal)")
    else:
        print_status("info", "Pas de NS trouvé pour le test AXFR")

    # --- Reverse DNS ---
    print_status("run", "Reverse DNS lookup...")
    stdout, stderr, rc = run_command(
        ["dig", "+short", "-x", target],
        timeout=TIMEOUT_MEDIUM
    )
    if rc == 0 and stdout.strip():
        results["reverse_dns"] = stdout.strip()
        print_finding("info", f"Reverse DNS: {stdout.strip()}")

    save_module_output(output_dir, "m01_dns_whois", results)
    return results
