#!/usr/bin/env python3
"""Module 11 : Subdomain Enumeration - subfinder + amass."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["subfinder"]
OPTIONAL_TOOLS = ["amass"]


def run(target, output_dir, options=None):
    """Énumère les sous-domaines."""
    print_section("Module 11 : Subdomain Enumeration")
    results = {"module": "subdomains", "target": target, "subdomains": set(), "findings": []}

    # --- Subfinder ---
    subfinder_output = f"{output_dir}/subfinder.txt"
    print_status("run", f"Subfinder: {target}")
    stdout, stderr, rc = run_command(
        ["subfinder", "-d", target, "-silent", "-o", subfinder_output],
        timeout=TIMEOUT_LONG
    )

    if rc == 0:
        if stdout:
            for line in stdout.strip().splitlines():
                sub = line.strip()
                if sub:
                    results["subdomains"].add(sub)
        # Aussi lire le fichier de sortie
        try:
            with open(subfinder_output, "r") as f:
                for line in f:
                    sub = line.strip()
                    if sub:
                        results["subdomains"].add(sub)
        except FileNotFoundError:
            pass
    else:
        print_status("warn", f"Subfinder échoué: {stderr[:100]}")

    # --- Amass (passif, rapide) ---
    from utils import check_tool
    if check_tool("amass"):
        print_status("run", f"Amass (passif): {target}")
        stdout, stderr, rc = run_command(
            ["amass", "enum", "-passive", "-d", target, "-timeout", "5"],
            timeout=TIMEOUT_LONG
        )
        if rc == 0 and stdout:
            for line in stdout.strip().splitlines():
                sub = line.strip()
                if sub and "." in sub:
                    results["subdomains"].add(sub)
    else:
        print_status("info", "Amass non installé, ignoré")

    # Afficher les résultats
    results["subdomains"] = sorted(results["subdomains"])
    for sub in results["subdomains"]:
        print_finding("info", sub)
        results["findings"].append({"type": "info", "detail": f"Sous-domaine: {sub}"})

    print_status("ok", f"{len(results['subdomains'])} sous-domaine(s) trouvé(s)")

    # Sauvegarder la liste
    subs_file = f"{output_dir}/subdomains_all.txt"
    with open(subs_file, "w") as f:
        f.write("\n".join(results["subdomains"]))

    save_module_output(output_dir, "m11_subdomains", results)
    return results
