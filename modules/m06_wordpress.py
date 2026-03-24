#!/usr/bin/env python3
"""Module 6 : WordPress Scan - WPScan + énumération API REST."""

import json
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["wpscan", "curl"]


def run(target, output_dir, options=None):
    """Scan WordPress complet."""
    print_section("Module 6 : WordPress Scan")
    url = get_base_url(target)
    results = {"module": "wordpress", "target": target, "findings": []}

    # Vérifier si c'est WordPress
    print_status("run", "Vérification WordPress...")
    stdout, stderr, rc = run_command(
        ["curl", "-sL", "-k", "--max-time", "10", f"{url}/wp-login.php"],
        timeout=30
    )
    is_wp = "wp-" in (stdout or "") or "wordpress" in (stdout or "").lower()

    if not is_wp:
        stdout2, _, _ = run_command(
            ["curl", "-sL", "-k", "--max-time", "10", url],
            timeout=30
        )
        is_wp = "wp-content" in (stdout2 or "") or "wp-includes" in (stdout2 or "")

    if not is_wp:
        print_status("info", "Le site ne semble pas être WordPress. Module ignoré.")
        results["is_wordpress"] = False
        save_module_output(output_dir, "m06_wordpress", results)
        return results

    results["is_wordpress"] = True
    print_status("ok", "WordPress détecté!")

    # --- WPScan ---
    print_status("run", "WPScan (enum users, plugins, themes)...")
    wpscan_args = [
        "wpscan", "--url", url,
        "--enumerate", "u,vp,vt,dbe",
        "--no-banner", "--random-user-agent",
        "--format", "json",
        "--output", f"{output_dir}/wpscan.json"
    ]
    # Ajouter API token si disponible
    api_token = (options or {}).get("wpscan_token")
    if api_token:
        wpscan_args.extend(["--api-token", api_token])

    stdout, stderr, rc = run_command(wpscan_args, timeout=TIMEOUT_LONG)

    # Parser le JSON de sortie
    try:
        wpscan_json_path = f"{output_dir}/wpscan.json"
        with open(wpscan_json_path, "r") as f:
            wpscan_data = json.load(f)

        # Version WP
        if "version" in wpscan_data:
            ver = wpscan_data["version"]
            print_finding("info", f"WordPress version: {ver.get('number', 'unknown')}")

        # Users
        if "users" in wpscan_data:
            for user in wpscan_data["users"]:
                print_finding("info", f"Utilisateur: {user}")
                results["findings"].append({"type": "info", "detail": f"User WP: {user}"})

        # Plugins vulnérables
        if "plugins" in wpscan_data:
            for name, data in wpscan_data["plugins"].items():
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    for v in vulns:
                        print_finding("high", f"Plugin vulnérable: {name} - {v.get('title', '')}")
                        results["findings"].append({
                            "type": "high",
                            "detail": f"Plugin vulnérable: {name} - {v.get('title', '')}"
                        })
                else:
                    print_finding("info", f"Plugin: {name} v{data.get('version', {}).get('number', '?')}")

    except (FileNotFoundError, json.JSONDecodeError):
        if stdout:
            results["wpscan_raw"] = stdout
            print_status("warn", "Parse JSON WPScan échoué, résultats bruts sauvegardés")

    # --- Enum manuelle API REST ---
    api_endpoints = [
        ("/wp-json/wp/v2/users", "Users API"),
        ("/wp-json/wp/v2/posts", "Posts API"),
        ("/wp-json/wp/v2/pages", "Pages API"),
        ("/wp-json/wp/v2/media", "Media API"),
        ("/wp-json/wp/v2/plugins", "Plugins API"),
        ("/wp-json/", "REST API Index"),
        ("/xmlrpc.php", "XML-RPC"),
        ("/wp-json/wp/v2/search?search=admin", "Search API"),
    ]

    print_status("run", "Énumération API REST WordPress...")
    for endpoint, desc in api_endpoints:
        stdout, _, rc = run_command(
            ["curl", "-sk", "--max-time", "10", f"{url}{endpoint}"],
            timeout=30, verbose=False
        )
        if rc == 0 and stdout and not any(e in stdout for e in ["rest_no_route", "rest_forbidden", "403"]):
            if len(stdout) > 10:
                print_finding("info", f"{desc}: accessible ({len(stdout)} bytes)")
                results["findings"].append({"type": "info", "detail": f"{desc} accessible"})
                if endpoint == "/xmlrpc.php" and "XML-RPC server accepts POST requests only" in stdout:
                    print_finding("medium", "XML-RPC activé (risque brute-force/DDoS)")
                    results["findings"].append({"type": "medium", "detail": "XML-RPC activé"})

    save_module_output(output_dir, "m06_wordpress", results)
    return results
