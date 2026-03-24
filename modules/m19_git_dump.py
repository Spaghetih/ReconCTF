#!/usr/bin/env python3
"""Module 19 : Git Dump - Récupération de dépôts .git exposés."""

from utils import run_command, print_section, print_status, print_finding, save_module_output, get_base_url
from config import TIMEOUT_MEDIUM


REQUIRED_TOOLS = ["git-dumper"]
FALLBACK_TOOLS = ["curl"]


def run(target, output_dir, options=None):
    """Tente de dumper un dépôt .git exposé."""
    print_section("Module 19 : Git Dump")
    url = get_base_url(target)
    results = {"module": "git_dump", "target": target, "findings": []}

    # Vérifier si .git est accessible
    print_status("run", f"Vérification .git/HEAD: {url}")
    stdout, _, rc = run_command(
        ["curl", "-sk", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}",
         f"{url}/.git/HEAD"],
        timeout=30, verbose=False
    )

    if stdout.strip() != "200":
        # Tester .git/config aussi
        stdout2, _, _ = run_command(
            ["curl", "-sk", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}",
             f"{url}/.git/config"],
            timeout=30, verbose=False
        )
        if stdout2.strip() != "200":
            print_status("ok", ".git non accessible (normal)")
            results["git_exposed"] = False
            save_module_output(output_dir, "m19_git_dump", results)
            return results

    print_finding("critical", ".git exposé! Tentative de dump...")
    results["git_exposed"] = True
    results["findings"].append({"type": "critical", "detail": "Dépôt .git exposé et accessible"})

    # Dump avec git-dumper
    from utils import check_tool
    dump_dir = f"{output_dir}/git_dump"

    if check_tool("git-dumper"):
        print_status("run", "git-dumper en cours...")
        stdout, stderr, rc = run_command(
            ["git-dumper", f"{url}/.git", dump_dir],
            timeout=TIMEOUT_MEDIUM
        )
        if rc == 0:
            print_finding("critical", f"Dépôt git dumpé dans {dump_dir}")
            results["findings"].append({"type": "critical", "detail": f"Git dumpé: {dump_dir}"})

            # Lister les fichiers récupérés
            stdout, _, _ = run_command(["find", dump_dir, "-type", "f"], timeout=10)
            if stdout:
                files = [f.strip() for f in stdout.strip().splitlines()[:20]]
                results["dumped_files"] = files
                for f in files:
                    print_finding("info", f"  Fichier: {f}")

            # Git log
            stdout, _, _ = run_command(
                ["git", "-C", dump_dir, "log", "--oneline", "-20"],
                timeout=10
            )
            if stdout:
                results["git_log"] = stdout
                print_finding("info", "Historique git:")
                for line in stdout.strip().splitlines()[:10]:
                    print_finding("info", f"  {line.strip()}")
    else:
        # Fallback: récupérer quelques fichiers manuellement
        print_status("warn", "git-dumper non installé. Récupération manuelle...")
        git_files = [".git/HEAD", ".git/config", ".git/description",
                     ".git/packed-refs", ".git/refs/heads/master", ".git/refs/heads/main"]
        for gf in git_files:
            stdout, _, rc = run_command(
                ["curl", "-sk", "--max-time", "5", f"{url}/{gf}"],
                timeout=15, verbose=False
            )
            if rc == 0 and stdout and "<!DOCTYPE" not in stdout:
                print_finding("high", f"{gf}: {stdout.strip()[:100]}")
                results["findings"].append({"type": "high", "detail": f"{gf}: {stdout.strip()[:80]}"})

    save_module_output(output_dir, "m19_git_dump", results)
    return results
