#!/usr/bin/env python3
"""Module 21 : Exploit Search - searchsploit."""

import json
from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["searchsploit"]


def run(target, output_dir, options=None):
    """Recherche d'exploits dans ExploitDB basée sur les services détectés."""
    print_section("Module 21 : Exploit Search (searchsploit)")
    results = {"module": "searchsploit", "target": target, "exploits": [], "findings": []}

    # Récupérer les services depuis le scan nmap (module 2)
    services_to_search = []

    # Essayer de charger les résultats nmap
    nmap_file = f"{output_dir}/m02_port_scan.json"
    try:
        with open(nmap_file, "r") as f:
            nmap_data = json.load(f)
        for port in nmap_data.get("open_ports", []):
            service = port.get("service", "")
            version = port.get("version", "")
            if service and version:
                services_to_search.append(f"{service} {version}")
            elif service:
                services_to_search.append(service)
    except (FileNotFoundError, json.JSONDecodeError):
        print_status("info", "Pas de résultats nmap trouvés. Recherche sur la cible directement.")
        services_to_search.append(target)

    # Aussi chercher via nmap xml s'il existe
    nmap_xml = f"{output_dir}/nmap_scan.xml"
    import os
    if os.path.exists(nmap_xml):
        print_status("run", "Searchsploit via nmap XML...")
        stdout, stderr, rc = run_command(
            ["searchsploit", "--nmap", nmap_xml, "-j"],
            timeout=TIMEOUT_MEDIUM
        )
        if rc == 0 and stdout:
            try:
                data = json.loads(stdout)
                for exploit in data.get("RESULTS_EXPLOIT", []):
                    entry = {
                        "title": exploit.get("Title", ""),
                        "path": exploit.get("Path", ""),
                        "type": exploit.get("Type", ""),
                    }
                    results["exploits"].append(entry)
                    print_finding("high", f"{entry['title']}")
            except json.JSONDecodeError:
                pass

    # Recherche par service
    for search_term in services_to_search:
        if len(search_term.strip()) < 3:
            continue
        print_status("run", f"searchsploit: {search_term}")
        stdout, stderr, rc = run_command(
            ["searchsploit", search_term, "-j"],
            timeout=TIMEOUT_MEDIUM
        )

        if rc == 0 and stdout:
            try:
                data = json.loads(stdout)
                for exploit in data.get("RESULTS_EXPLOIT", []):
                    entry = {
                        "title": exploit.get("Title", ""),
                        "path": exploit.get("Path", ""),
                        "type": exploit.get("Type", ""),
                        "search_term": search_term,
                    }
                    # Éviter les doublons
                    if entry["title"] not in [e["title"] for e in results["exploits"]]:
                        results["exploits"].append(entry)
                        severity = "high" if "remote" in entry["type"].lower() else "medium"
                        print_finding(severity, f"[{entry['type']}] {entry['title']}")
                        results["findings"].append({
                            "type": severity,
                            "detail": f"Exploit: {entry['title']}"
                        })
            except json.JSONDecodeError:
                # Fallback: parse texte
                for line in stdout.splitlines():
                    if "|" in line and "Exploit Title" not in line:
                        print_finding("info", line.strip()[:100])

    print_status("ok", f"{len(results['exploits'])} exploit(s) trouvé(s)")
    save_module_output(output_dir, "m21_searchsploit", results)
    return results
