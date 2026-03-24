#!/usr/bin/env python3
"""Module 22 : Bruteforce - Hydra."""

import json
import os
from utils import run_command, print_section, print_status, print_finding, save_module_output, ask_yes_no
from config import TIMEOUT_VERY_LONG


REQUIRED_TOOLS = ["hydra"]

DEFAULT_USERLIST = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
DEFAULT_PASSLIST = "/usr/share/seclists/Passwords/Common-Credentials/top-1000.txt"
FALLBACK_PASSLIST = "/usr/share/wordlists/rockyou.txt"


def run(target, output_dir, options=None):
    """Brute-force de services avec Hydra."""
    print_section("Module 22 : Bruteforce (Hydra)")
    results = {"module": "bruteforce", "target": target, "credentials": [], "findings": []}

    # Déterminer les services à brute-forcer depuis nmap
    services_to_brute = []
    nmap_file = f"{output_dir}/m02_port_scan.json"
    try:
        with open(nmap_file, "r") as f:
            nmap_data = json.load(f)
        for port_info in nmap_data.get("open_ports", []):
            service = port_info.get("service", "").lower()
            port = port_info.get("port", "").split("/")[0]
            if service in ("ssh", "ftp", "telnet", "mysql", "postgresql", "smb",
                           "rdp", "vnc", "pop3", "imap", "smtp"):
                services_to_brute.append({"service": service, "port": port})
    except (FileNotFoundError, json.JSONDecodeError):
        # Fallback: tester SSH et FTP
        print_status("info", "Pas de résultats nmap. Test SSH (22) et FTP (21) par défaut.")
        services_to_brute = [
            {"service": "ssh", "port": "22"},
            {"service": "ftp", "port": "21"},
        ]

    if not services_to_brute:
        print_status("ok", "Aucun service brute-forceable détecté")
        save_module_output(output_dir, "m22_bruteforce", results)
        return results

    # Wordlists
    userlist = (options or {}).get("userlist") or DEFAULT_USERLIST
    passlist = (options or {}).get("passlist") or DEFAULT_PASSLIST
    if not os.path.exists(passlist):
        passlist = FALLBACK_PASSLIST

    print_status("info", f"Services à tester: {', '.join(s['service'] for s in services_to_brute)}")
    print_status("info", f"Userlist: {userlist}")
    print_status("info", f"Passlist: {passlist}")

    for svc in services_to_brute:
        service = svc["service"]
        port = svc["port"]

        print_status("run", f"Hydra {service}://{target}:{port}")
        hydra_output = f"{output_dir}/hydra_{service}.txt"

        stdout, stderr, rc = run_command(
            [
                "hydra",
                "-L", userlist,
                "-P", passlist,
                "-s", port,
                "-o", hydra_output,
                "-t", "4",
                "-f",  # Stop au premier résultat
                target, service,
            ],
            timeout=TIMEOUT_VERY_LONG
        )

        if rc == 0 or stdout:
            for line in stdout.splitlines():
                line_s = line.strip()
                if "login:" in line_s.lower() and "password:" in line_s.lower():
                    print_finding("critical", f"CREDENTIALS TROUVÉS: {line_s}")
                    results["credentials"].append({
                        "service": service,
                        "port": port,
                        "detail": line_s
                    })
                    results["findings"].append({
                        "type": "critical",
                        "detail": f"Credentials: {line_s}"
                    })

            if not any(c["service"] == service for c in results["credentials"]):
                print_status("ok", f"Aucun credential trouvé pour {service}")
        else:
            print_status("warn", f"Hydra {service} échoué: {stderr[:100]}")

    save_module_output(output_dir, "m22_bruteforce", results)
    return results
