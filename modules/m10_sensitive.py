#!/usr/bin/env python3
"""Module 10 : Fichiers sensibles - Détection de fichiers exposés."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_SHORT, SENSITIVE_FILES


REQUIRED_TOOLS = ["curl"]


def run(target, output_dir, options=None):
    """Teste la présence de fichiers sensibles."""
    print_section("Module 10 : Fichiers Sensibles")
    url = get_base_url(target)
    results = {"module": "sensitive_files", "target": target, "exposed": [], "findings": []}

    total = len(SENSITIVE_FILES)
    print_status("run", f"Test de {total} fichiers sensibles...")

    for i, filepath in enumerate(SENSITIVE_FILES, 1):
        test_url = f"{url}/{filepath}"
        stdout, stderr, rc = run_command(
            ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}:%{size_download}",
             "--max-time", "5", test_url],
            timeout=TIMEOUT_SHORT, verbose=False
        )

        if rc == 0 and stdout:
            parts = stdout.strip().split(":")
            if len(parts) == 2:
                status_code = parts[0]
                size = parts[1]

                if status_code == "200" and int(size) > 0:
                    severity = "high"
                    if filepath in (".env", "wp-config.php", "id_rsa", "etc/passwd", "etc/shadow",
                                    ".htpasswd", "database.yml"):
                        severity = "critical"
                    elif filepath in ("robots.txt", "sitemap.xml", ".well-known/security.txt",
                                      "composer.json", "package.json"):
                        severity = "low"
                    elif filepath.endswith((".sql", ".zip", ".tar.gz", ".bak")):
                        severity = "critical"

                    exposed = {"path": filepath, "status": status_code, "size": size}
                    results["exposed"].append(exposed)
                    print_finding(severity, f"/{filepath:<45} [Status: {status_code}, Size: {size}B]")
                    results["findings"].append({
                        "type": severity,
                        "detail": f"Fichier exposé: /{filepath} ({size}B)"
                    })

        # Progression
        if i % 10 == 0:
            print(f"\r  [*] Progression: {i}/{total}", end="", flush=True)

    print()  # Nouvelle ligne après progression
    print_status("ok", f"{len(results['exposed'])} fichier(s) sensible(s) trouvé(s) sur {total} testés")

    save_module_output(output_dir, "m10_sensitive", results)
    return results
