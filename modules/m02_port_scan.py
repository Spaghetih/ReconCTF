#!/usr/bin/env python3
"""Module 2 : Port Scan - Nmap scan ports + versions."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["nmap"]


def run(target, output_dir, options=None):
    """Lance le scan de ports avec nmap."""
    print_section("Module 2 : Port Scan (nmap)")
    results = {"module": "port_scan", "target": target, "open_ports": [], "findings": []}

    # Scan des 1000 ports + détection de version + scripts par défaut
    nmap_output = f"{output_dir}/nmap_scan"
    print_status("run", "Scan nmap -sC -sV (top 1000 ports)...")
    stdout, stderr, rc = run_command(
        ["nmap", "-sC", "-sV", "-oA", nmap_output, "--open", target],
        timeout=TIMEOUT_LONG
    )

    if rc == 0:
        results["raw_output"] = stdout
        # Parse les ports ouverts
        for line in stdout.splitlines():
            line = line.strip()
            if "/tcp" in line or "/udp" in line:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "open":
                    port_proto = parts[0]
                    service = parts[2]
                    version = " ".join(parts[3:]) if len(parts) > 3 else ""
                    port_info = {
                        "port": port_proto,
                        "service": service,
                        "version": version
                    }
                    results["open_ports"].append(port_info)
                    print_finding("info", f"{port_proto:<12} {service:<15} {version}")
                    results["findings"].append({
                        "type": "info",
                        "detail": f"Port ouvert: {port_proto} - {service} {version}"
                    })

        # Détection OS si disponible
        for line in stdout.splitlines():
            if "OS details:" in line or "Running:" in line:
                print_finding("info", line.strip())
                results["os_detection"] = line.strip()

        if not results["open_ports"]:
            print_status("warn", "Aucun port ouvert détecté")
        else:
            print_status("ok", f"{len(results['open_ports'])} port(s) ouvert(s) détecté(s)")

    else:
        print_status("error", f"Nmap échoué: {stderr[:200]}")

    # Scan UDP rapide (top 20)
    print_status("run", "Scan UDP rapide (top 20)...")
    stdout, stderr, rc = run_command(
        ["nmap", "-sU", "--top-ports", "20", "--open", target],
        timeout=TIMEOUT_LONG
    )
    if rc == 0:
        results["udp_raw"] = stdout
        for line in stdout.splitlines():
            if "/udp" in line and "open" in line and "filtered" not in line:
                print_finding("info", f"UDP: {line.strip()}")
                results["findings"].append({"type": "info", "detail": f"UDP: {line.strip()}"})

    save_module_output(output_dir, "m02_port_scan", results)
    return results
