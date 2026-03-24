#!/usr/bin/env python3
"""Module 5 : SSL/TLS Analysis - Certificats, ciphers faibles."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["sslscan"]


def run(target, output_dir, options=None):
    """Analyse SSL/TLS de la cible."""
    print_section("Module 5 : SSL/TLS Analysis")
    results = {"module": "ssl_scan", "target": target, "findings": []}

    # --- SSLScan ---
    print_status("run", f"SSLScan: {target}")
    stdout, stderr, rc = run_command(
        ["sslscan", "--no-colour", target],
        timeout=TIMEOUT_MEDIUM
    )

    if rc == 0:
        results["sslscan_raw"] = stdout

        # Analyse des résultats
        for line in stdout.splitlines():
            line_s = line.strip()
            # Ciphers faibles
            if any(weak in line_s.upper() for weak in ["RC4", "DES", "NULL", "EXPORT", "MD5"]):
                if "Accepted" in line_s:
                    print_finding("high", f"Cipher faible: {line_s}")
                    results["findings"].append({"type": "high", "detail": f"Cipher faible: {line_s}"})

            # SSLv2/SSLv3
            if ("SSLv2" in line_s or "SSLv3" in line_s) and "Enabled" in line_s:
                print_finding("critical", f"Protocole obsolète: {line_s}")
                results["findings"].append({"type": "critical", "detail": f"Protocole obsolète: {line_s}"})

            # TLS 1.0 / 1.1
            if ("TLSv1.0" in line_s or "TLSv1.1" in line_s) and "Enabled" in line_s:
                print_finding("medium", f"Protocole déprécié: {line_s}")
                results["findings"].append({"type": "medium", "detail": f"Protocole déprécié: {line_s}"})

            # Certificat
            if "Subject:" in line_s:
                print_finding("info", line_s)
            if "Not valid after:" in line_s or "Altnames:" in line_s:
                print_finding("info", line_s)
            if "Self-signed" in line_s:
                print_finding("medium", "Certificat auto-signé détecté")
                results["findings"].append({"type": "medium", "detail": "Certificat auto-signé"})

    else:
        print_status("warn", f"SSLScan échoué: {stderr[:100]}")

    # --- Nmap SSL scripts ---
    print_status("run", "Nmap SSL scripts...")
    stdout, stderr, rc = run_command(
        ["nmap", "--script", "ssl-enum-ciphers,ssl-cert,ssl-heartbleed", "-p", "443", target],
        timeout=TIMEOUT_MEDIUM
    )
    if rc == 0:
        results["nmap_ssl"] = stdout
        if "VULNERABLE" in stdout:
            print_finding("critical", "Vulnérabilité SSL détectée par nmap!")
            results["findings"].append({"type": "critical", "detail": "Vulnérabilité SSL (nmap scripts)"})
        if "heartbleed" in stdout.lower() and "VULNERABLE" in stdout:
            print_finding("critical", "Heartbleed (CVE-2014-0160) détecté!")
            results["findings"].append({"type": "critical", "detail": "Heartbleed CVE-2014-0160"})
    else:
        print_status("warn", f"Nmap SSL échoué: {stderr[:100]}")

    if not results["findings"]:
        print_status("ok", "Configuration SSL/TLS correcte")

    save_module_output(output_dir, "m05_ssl_scan", results)
    return results
