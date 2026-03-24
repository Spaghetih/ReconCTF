#!/usr/bin/env python3
"""Module 15 : DNS Bruteforce - dnsrecon + fierce."""

import os
from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["dnsrecon"]
OPTIONAL_TOOLS = ["fierce"]

DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
FALLBACK_WORDLIST = "/usr/share/wordlists/seclists/Discovery/DNS/namelist.txt"


def _get_wordlist():
    if os.path.exists(DEFAULT_WORDLIST):
        return DEFAULT_WORDLIST
    if os.path.exists(FALLBACK_WORDLIST):
        return FALLBACK_WORDLIST
    return None


def run(target, output_dir, options=None):
    """Brute-force DNS de sous-domaines."""
    print_section("Module 15 : DNS Bruteforce")
    results = {"module": "dns_brute", "target": target, "found": [], "findings": []}

    wordlist = (options or {}).get("dns_wordlist") or _get_wordlist()

    # --- dnsrecon ---
    print_status("run", f"dnsrecon brute: {target}")
    args = ["dnsrecon", "-d", target, "-t", "brt"]
    if wordlist:
        args.extend(["-D", wordlist])
        print_status("info", f"Wordlist: {wordlist}")

    stdout, stderr, rc = run_command(args, timeout=TIMEOUT_LONG)

    if rc == 0 or stdout:
        results["dnsrecon_raw"] = stdout
        for line in stdout.splitlines():
            line_s = line.strip()
            if any(rtype in line_s for rtype in [" A ", " AAAA ", " CNAME "]) and target in line_s:
                print_finding("info", line_s)
                results["found"].append(line_s)
                results["findings"].append({"type": "info", "detail": line_s})

    # --- fierce ---
    from utils import check_tool
    if check_tool("fierce"):
        print_status("run", f"fierce: {target}")
        fierce_args = ["fierce", "--domain", target]
        if wordlist:
            fierce_args.extend(["--subdomain-file", wordlist])

        stdout, stderr, rc = run_command(fierce_args, timeout=TIMEOUT_LONG)
        if rc == 0 and stdout:
            results["fierce_raw"] = stdout
            for line in stdout.splitlines():
                line_s = line.strip()
                if target in line_s and ("Found:" in line_s or "." in line_s.split()[0] if line_s.split() else False):
                    if line_s not in [f["detail"] for f in results["findings"]]:
                        print_finding("info", line_s)
                        results["findings"].append({"type": "info", "detail": line_s})
    else:
        print_status("info", "fierce non installé, ignoré")

    print_status("ok", f"{len(results['found'])} entrée(s) trouvée(s)")
    save_module_output(output_dir, "m15_dns_brute", results)
    return results
