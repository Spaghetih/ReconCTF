#!/usr/bin/env python3
"""Module 24 : Screenshots - gowitness."""

import json
import os
from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["gowitness"]


def run(target, output_dir, options=None):
    """Screenshots automatiques des cibles web."""
    print_section("Module 24 : Screenshots (gowitness)")
    url = get_base_url(target)
    results = {"module": "screenshots", "target": target, "screenshots": [], "findings": []}

    screenshots_dir = f"{output_dir}/screenshots"
    os.makedirs(screenshots_dir, exist_ok=True)

    # Screenshot de la cible principale
    urls_to_screenshot = [url]

    # Ajouter HTTPS si on teste HTTP
    if url.startswith("http://"):
        urls_to_screenshot.append(url.replace("http://", "https://"))

    # Charger les sous-domaines si disponibles
    subs_file = f"{output_dir}/subdomains_all.txt"
    if os.path.exists(subs_file):
        with open(subs_file, "r") as f:
            subs = [line.strip() for line in f if line.strip()]
        for sub in subs[:50]:  # Limiter à 50
            urls_to_screenshot.append(f"http://{sub}")

    # Créer un fichier d'URLs
    urls_file = f"{output_dir}/urls_screenshot.txt"
    with open(urls_file, "w") as f:
        f.write("\n".join(urls_to_screenshot))

    print_status("run", f"gowitness: {len(urls_to_screenshot)} URL(s)")

    # gowitness scan
    stdout, stderr, rc = run_command(
        [
            "gowitness", "scan", "file",
            "-f", urls_file,
            "--screenshot-path", screenshots_dir,
            "--timeout", "15",
        ],
        timeout=TIMEOUT_LONG
    )

    if rc == 0 or stdout:
        results["raw_output"] = stdout

        # Lister les screenshots générés
        try:
            screenshots = [f for f in os.listdir(screenshots_dir) if f.endswith((".png", ".jpg"))]
            results["screenshots"] = screenshots
            for s in screenshots:
                print_finding("info", f"Screenshot: {s}")
                results["findings"].append({"type": "info", "detail": f"Screenshot: {s}"})
            print_status("ok", f"{len(screenshots)} screenshot(s) sauvegardé(s) dans {screenshots_dir}")
        except FileNotFoundError:
            print_status("warn", "Dossier screenshots non trouvé")
    else:
        print_status("warn", f"gowitness échoué: {stderr[:100]}")
        # Fallback: essayer screenshot unique
        print_status("run", "Fallback: screenshot unique...")
        stdout, stderr, rc = run_command(
            ["gowitness", "single", url, "--screenshot-path", screenshots_dir],
            timeout=60
        )
        if rc == 0:
            print_status("ok", "Screenshot principal sauvegardé")

    save_module_output(output_dir, "m24_screenshots", results)
    return results
