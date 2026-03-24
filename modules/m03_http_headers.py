#!/usr/bin/env python3
"""Module 3 : HTTP Headers - Headers HTTP, sécurité, technologies."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_MEDIUM, SECURITY_HEADERS


REQUIRED_TOOLS = ["curl", "whatweb"]


def run(target, output_dir, options=None):
    """Analyse les headers HTTP et détecte les technologies."""
    print_section("Module 3 : HTTP Headers & Technologies")
    url = get_base_url(target)
    results = {"module": "http_headers", "target": target, "url": url, "findings": []}

    # --- Headers HTTP ---
    print_status("run", f"Récupération headers HTTP: {url}")
    stdout, stderr, rc = run_command(
        ["curl", "-sIL", "-k", "--max-time", "15", url],
        timeout=TIMEOUT_MEDIUM
    )

    if rc == 0:
        results["raw_headers"] = stdout
        headers = {}
        for line in stdout.splitlines():
            if ":" in line:
                key, _, value = line.partition(":")
                headers[key.strip()] = value.strip()

        results["headers"] = headers

        # Infos serveur
        if "Server" in headers:
            print_finding("info", f"Server: {headers['Server']}")
        if "X-Powered-By" in headers:
            print_finding("medium", f"X-Powered-By exposé: {headers['X-Powered-By']}")
            results["findings"].append({"type": "medium", "detail": f"X-Powered-By: {headers['X-Powered-By']}"})

        # Headers de sécurité manquants
        missing = []
        present = []
        for h in SECURITY_HEADERS:
            if any(h.lower() == k.lower() for k in headers):
                present.append(h)
                print_finding("info", f"Header présent: {h}")
            else:
                missing.append(h)
                print_finding("medium", f"Header manquant: {h}")
                results["findings"].append({"type": "medium", "detail": f"Header de sécurité manquant: {h}"})

        results["security_headers"] = {"present": present, "missing": missing}

        # Cookies sans flags
        for line in stdout.splitlines():
            if line.lower().startswith("set-cookie:"):
                cookie = line.split(":", 1)[1].strip()
                flags_missing = []
                if "httponly" not in cookie.lower():
                    flags_missing.append("HttpOnly")
                if "secure" not in cookie.lower():
                    flags_missing.append("Secure")
                if "samesite" not in cookie.lower():
                    flags_missing.append("SameSite")
                if flags_missing:
                    detail = f"Cookie sans: {', '.join(flags_missing)} -> {cookie[:60]}"
                    print_finding("medium", detail)
                    results["findings"].append({"type": "medium", "detail": detail})
    else:
        print_status("error", f"Curl échoué: {stderr[:100]}")

    # --- WhatWeb ---
    print_status("run", "Détection technologies (whatweb)...")
    stdout, stderr, rc = run_command(
        ["whatweb", "-a", "3", "--color=never", url],
        timeout=TIMEOUT_MEDIUM
    )

    if rc == 0:
        results["whatweb"] = stdout
        print_finding("info", f"Technologies: {stdout.strip()[:200]}")
    else:
        print_status("warn", f"WhatWeb échoué: {stderr[:100]}")

    save_module_output(output_dir, "m03_http_headers", results)
    return results
