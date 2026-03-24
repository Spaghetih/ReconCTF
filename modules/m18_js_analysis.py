#!/usr/bin/env python3
"""Module 18 : JS Analysis - LinkFinder / SecretFinder."""

import re
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["python3"]


def _find_js_files(url):
    """Récupère la page et extrait les URLs de fichiers JS."""
    stdout, _, rc = run_command(
        ["curl", "-sL", "-k", "--max-time", "15", url],
        timeout=30, verbose=False
    )
    js_files = set()
    if rc == 0 and stdout:
        # Trouver les fichiers JS
        patterns = [
            r'src=["\']([^"\']*\.js[^"\']*)["\']',
            r'href=["\']([^"\']*\.js[^"\']*)["\']',
        ]
        for pattern in patterns:
            matches = re.findall(pattern, stdout, re.IGNORECASE)
            for match in matches:
                if match.startswith("//"):
                    match = f"https:{match}"
                elif match.startswith("/"):
                    match = f"{url.rstrip('/')}{match}"
                elif not match.startswith("http"):
                    match = f"{url.rstrip('/')}/{match}"
                js_files.add(match)
    return js_files


def run(target, output_dir, options=None):
    """Analyse les fichiers JavaScript pour trouver endpoints et secrets."""
    print_section("Module 18 : JS Analysis")
    url = get_base_url(target)
    results = {"module": "js_analysis", "target": target, "endpoints": [], "secrets": [], "findings": []}

    # Trouver les fichiers JS
    print_status("run", f"Recherche de fichiers JS: {url}")
    js_files = _find_js_files(url)
    print_status("ok", f"{len(js_files)} fichier(s) JS trouvé(s)")

    # Patterns de secrets à chercher
    secret_patterns = {
        "API Key": r'(?:api[_-]?key|apikey)["\s:=]+["\']([a-zA-Z0-9_\-]{20,})["\']',
        "Token": r'(?:token|auth|bearer)["\s:=]+["\']([a-zA-Z0-9_\-\.]{20,})["\']',
        "Password": r'(?:password|passwd|pwd)["\s:=]+["\']([^"\']{4,})["\']',
        "AWS Key": r'(?:AKIA[0-9A-Z]{16})',
        "Private Key": r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
        "Email": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        "Internal URL": r'https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[^\s"\']*',
    }

    endpoint_patterns = [
        r'["\']/(api/[a-zA-Z0-9_/\-\.]+)["\']',
        r'["\']/(v[0-9]+/[a-zA-Z0-9_/\-\.]+)["\']',
        r'(?:fetch|axios|get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
        r'url\s*[:=]\s*["\']([^"\']+)["\']',
    ]

    for js_url in js_files:
        print_status("run", f"Analyse: {js_url[:80]}")
        stdout, _, rc = run_command(
            ["curl", "-sL", "-k", "--max-time", "10", js_url],
            timeout=30, verbose=False
        )
        if rc != 0 or not stdout:
            continue

        # Chercher des endpoints
        for pattern in endpoint_patterns:
            matches = re.findall(pattern, stdout, re.IGNORECASE)
            for match in matches:
                if match not in results["endpoints"] and len(match) > 3:
                    results["endpoints"].append(match)
                    print_finding("info", f"Endpoint: {match}")

        # Chercher des secrets
        for name, pattern in secret_patterns.items():
            matches = re.findall(pattern, stdout, re.IGNORECASE)
            for match in matches:
                secret_entry = {"type": name, "value": match[:50], "source": js_url}
                results["secrets"].append(secret_entry)
                print_finding("high", f"{name}: {match[:50]}... (dans {js_url.split('/')[-1]})")
                results["findings"].append({
                    "type": "high",
                    "detail": f"Secret JS ({name}): {match[:50]}..."
                })

    # Résumé
    for ep in results["endpoints"][:30]:
        results["findings"].append({"type": "info", "detail": f"Endpoint JS: {ep}"})

    print_status("ok", f"{len(results['endpoints'])} endpoint(s), {len(results['secrets'])} secret(s)")
    save_module_output(output_dir, "m18_js_analysis", results)
    return results
