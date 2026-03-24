#!/usr/bin/env python3
"""Module 20 : CMS Detection - droopescan + CMSeek."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["droopescan"]
OPTIONAL_TOOLS = ["cmseek"]


def run(target, output_dir, options=None):
    """Détection et scan de CMS (hors WordPress)."""
    print_section("Module 20 : CMS Detection")
    url = get_base_url(target)
    results = {"module": "cms_detect", "target": target, "findings": []}

    # --- droopescan ---
    from utils import check_tool

    if check_tool("droopescan"):
        print_status("run", f"droopescan: {url}")
        stdout, stderr, rc = run_command(
            ["droopescan", "scan", "-u", url],
            timeout=TIMEOUT_LONG
        )

        if rc == 0 or stdout:
            results["droopescan_raw"] = stdout
            for line in stdout.splitlines():
                line_s = line.strip()
                if line_s and not line_s.startswith("[+]") and not line_s.startswith("---"):
                    if any(k in line_s.lower() for k in ["version", "plugin", "theme", "user", "interesting"]):
                        print_finding("info", line_s)
                        results["findings"].append({"type": "info", "detail": line_s})
        else:
            print_status("warn", f"droopescan échoué: {stderr[:100]}")
    else:
        print_status("warn", "droopescan non installé")

    # --- CMSeek ---
    if check_tool("cmseek"):
        print_status("run", f"CMSeek: {url}")
        stdout, stderr, rc = run_command(
            ["cmseek", "-u", url, "--batch"],
            timeout=TIMEOUT_LONG
        )

        if rc == 0 or stdout:
            results["cmseek_raw"] = stdout
            for line in stdout.splitlines():
                line_s = line.strip()
                if any(k in line_s.lower() for k in ["detected", "cms", "version", "joomla", "drupal", "moodle"]):
                    print_finding("info", line_s)
                    results["findings"].append({"type": "info", "detail": line_s})
    else:
        print_status("info", "CMSeek non installé, ignoré")

    # --- Détection manuelle ---
    print_status("run", "Détection manuelle de CMS...")
    cms_signatures = {
        "Joomla": ["/administrator/", "/components/com_", "Joomla!"],
        "Drupal": ["/sites/default/", "Drupal", "/core/misc/drupal.js"],
        "Magento": ["/skin/frontend/", "Mage.Cookies", "/js/mage/"],
        "PrestaShop": ["/themes/default-bootstrap/", "prestashop"],
        "Moodle": ["/theme/boost/", "/lib/requirejs.php"],
        "Laravel": ["laravel_session", "XSRF-TOKEN"],
    }

    stdout, _, rc = run_command(
        ["curl", "-sLk", "--max-time", "15", url],
        timeout=30, verbose=False
    )

    if rc == 0 and stdout:
        for cms, signatures in cms_signatures.items():
            for sig in signatures:
                if sig.lower() in stdout.lower():
                    print_finding("info", f"CMS potentiel: {cms} (signature: {sig})")
                    results["findings"].append({"type": "info", "detail": f"CMS détecté: {cms}"})
                    break

    if not results["findings"]:
        print_status("ok", "Aucun CMS alternatif détecté")

    save_module_output(output_dir, "m20_cms_detect", results)
    return results
