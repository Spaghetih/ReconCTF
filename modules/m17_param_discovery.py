#!/usr/bin/env python3
"""Module 17 : Parameter Discovery - Arjun."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["arjun"]


def run(target, output_dir, options=None):
    """Découverte de paramètres HTTP cachés."""
    print_section("Module 17 : Parameter Discovery (Arjun)")
    url = get_base_url(target)
    results = {"module": "param_discovery", "target": target, "params": [], "findings": []}

    arjun_output = f"{output_dir}/arjun.json"

    # URL à tester
    test_urls = (options or {}).get("arjun_urls", [url])
    if isinstance(test_urls, str):
        test_urls = [test_urls]

    for test_url in test_urls:
        print_status("run", f"Arjun: {test_url}")
        stdout, stderr, rc = run_command(
            [
                "arjun", "-u", test_url,
                "-oJ", arjun_output,
                "-t", "10",
                "--stable",
            ],
            timeout=TIMEOUT_LONG
        )

        if rc == 0 or stdout:
            results["raw_output"] = stdout
            for line in stdout.splitlines():
                line_s = line.strip()
                if "parameter" in line_s.lower() or "param" in line_s.lower():
                    print_finding("info", line_s)
                    results["findings"].append({"type": "info", "detail": line_s})

            # Parser le JSON
            try:
                import json
                with open(arjun_output, "r") as f:
                    arjun_data = json.load(f)
                for url_key, params in arjun_data.items():
                    for param in params:
                        results["params"].append({"url": url_key, "param": param})
                        print_finding("medium", f"Paramètre trouvé: {param} sur {url_key}")
                        results["findings"].append({
                            "type": "medium",
                            "detail": f"Paramètre caché: {param} sur {url_key}"
                        })
            except (FileNotFoundError, Exception):
                pass
        else:
            print_status("warn", f"Arjun échoué: {stderr[:100]}")

    print_status("ok", f"{len(results['params'])} paramètre(s) trouvé(s)")
    save_module_output(output_dir, "m17_param_discovery", results)
    return results
