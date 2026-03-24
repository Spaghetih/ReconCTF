#!/usr/bin/env python3
"""ReconCTF - Automated Reconnaissance for CTF.

Usage:
    sudo python3 main.py
"""

import sys
import os
import importlib
import signal

# Ajouter le répertoire courant au path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Colors, MODULES, get_output_dir
from utils import (
    banner, check_root, check_tool, check_tools_for_module,
    print_section, print_status, print_finding, validate_target,
    ask_yes_no, clear_screen
)
from reporter import generate_report


# Mapping module_id -> module python
MODULE_MAP = {
    1:  "modules.m01_dns_whois",
    2:  "modules.m02_port_scan",
    3:  "modules.m03_http_headers",
    4:  "modules.m04_waf_detect",
    5:  "modules.m05_ssl_scan",
    6:  "modules.m06_wordpress",
    7:  "modules.m07_nikto",
    8:  "modules.m08_fuzzing",
    9:  "modules.m09_nuclei",
    10: "modules.m10_sensitive",
    11: "modules.m11_subdomains",
    12: "modules.m12_osint",
    13: "modules.m13_smb",
    14: "modules.m14_snmp",
    15: "modules.m15_dns_brute",
    16: "modules.m16_sqlmap",
    17: "modules.m17_param_discovery",
    18: "modules.m18_js_analysis",
    19: "modules.m19_git_dump",
    20: "modules.m20_cms_detect",
    21: "modules.m21_searchsploit",
    22: "modules.m22_bruteforce",
    23: "modules.m23_vhost",
    24: "modules.m24_screenshots",
}


def signal_handler(sig, frame):
    """Gestion propre de Ctrl+C."""
    print(f"\n\n  {Colors.yellow('[!]')} Interruption. Au revoir!\n")
    sys.exit(0)


signal.signal(signal.SIGINT, signal_handler)


def display_modules():
    """Affiche la liste des modules."""
    print(f"\n  {Colors.bold('Modules disponibles :')}\n")
    print(f"  {'N°':<5} {'Module':<25} {'Outil':<25} {'Description'}")
    print(f"  {'─' * 95}")
    for mid, info in MODULES.items():
        # Vérifier si l'outil principal est installé
        main_tool = info['tool'].split()[0].split('+')[0].strip()
        installed = check_tool(main_tool)
        status = Colors.green("*") if installed else Colors.red("x")
        print(f"  {status} {mid:<4} {info['name']:<24} {info['tool']:<24} {info['desc']}")
    print(f"\n  {Colors.green('*')} = installé  {Colors.red('x')} = non installé\n")


def display_menu():
    """Affiche le menu principal."""
    print(f"\n  {Colors.bold('Menu Principal :')}\n")
    print(f"  {Colors.cyan('[1]')} Scan complet (tous les modules)")
    print(f"  {Colors.cyan('[2]')} Scan rapide (modules 1-5)")
    print(f"  {Colors.cyan('[3]')} Scan web (modules 3,4,6,7,8,9,10,16,17,18)")
    print(f"  {Colors.cyan('[4]')} Scan réseau (modules 1,2,5,13,14)")
    print(f"  {Colors.cyan('[5]')} Scan OSINT (modules 1,11,12,15)")
    print(f"  {Colors.cyan('[6]')} Sélection manuelle des modules")
    print(f"  {Colors.cyan('[7]')} Afficher les modules")
    print(f"  {Colors.cyan('[8]')} Vérifier les dépendances")
    print(f"  {Colors.cyan('[0]')} Quitter")
    print()


def select_modules():
    """Permet la sélection manuelle des modules."""
    display_modules()
    print(f"  {Colors.cyan('[?]')} Entrez les numéros des modules (ex: 1,2,5,8 ou 1-5,8,10-12)")
    choice = input(f"  {Colors.cyan('[>]')} Modules: ").strip()

    selected = set()
    for part in choice.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                for i in range(int(start), int(end) + 1):
                    if i in MODULES:
                        selected.add(i)
            except ValueError:
                pass
        else:
            try:
                n = int(part)
                if n in MODULES:
                    selected.add(n)
            except ValueError:
                pass

    return sorted(selected)


def check_dependencies():
    """Vérifie toutes les dépendances."""
    print_section("Vérification des dépendances")

    all_tools = set()
    for mid, mod_path in MODULE_MAP.items():
        try:
            mod = importlib.import_module(mod_path)
            for tool in getattr(mod, "REQUIRED_TOOLS", []):
                all_tools.add((tool, MODULES[mid]["name"], True))
            for tool in getattr(mod, "OPTIONAL_TOOLS", []):
                all_tools.add((tool, MODULES[mid]["name"], False))
        except ImportError:
            pass

    missing_required = []
    missing_optional = []

    for tool, module_name, required in sorted(all_tools):
        installed = check_tool(tool)
        if installed:
            print_status("ok", f"{tool:<20} installé  ({module_name})")
        elif required:
            print_status("error", f"{tool:<20} MANQUANT  ({module_name})")
            missing_required.append(tool)
        else:
            print_status("warn", f"{tool:<20} optionnel ({module_name})")
            missing_optional.append(tool)

    print()
    if missing_required:
        print_status("error", f"{len(missing_required)} outil(s) requis manquant(s): {', '.join(missing_required)}")
        print_status("info", "Installez-les avec: sudo apt install <outil> ou pip3 install <outil>")
        print_status("info", "Ou lancez: sudo bash install.sh")
    else:
        print_status("ok", "Toutes les dépendances requises sont installées!")

    if missing_optional:
        print_status("warn", f"{len(missing_optional)} outil(s) optionnel(s) manquant(s)")


def run_modules(target, module_ids, options=None):
    """Exécute une liste de modules."""
    output_dir = get_output_dir(target)
    all_results = []
    total = len(module_ids)

    print(f"\n  {Colors.bold(f'Cible: {target}')}")
    print(f"  {Colors.bold(f'Modules: {total}')}")
    print(f"  {Colors.bold(f'Output: {output_dir}')}\n")

    for i, mid in enumerate(module_ids, 1):
        mod_path = MODULE_MAP.get(mid)
        if not mod_path:
            continue

        info = MODULES[mid]
        print(f"\n  {Colors.MAGENTA}{'━' * 70}{Colors.RESET}")
        print(f"  {Colors.bold(f'[{i}/{total}]')} {Colors.magenta(info['name'])} ({info['tool']})")
        print(f"  {Colors.MAGENTA}{'━' * 70}{Colors.RESET}")

        try:
            mod = importlib.import_module(mod_path)

            # Vérifier les outils requis
            missing = check_tools_for_module(getattr(mod, "REQUIRED_TOOLS", []))
            if missing:
                print_status("error", f"Outils manquants: {', '.join(missing)} - Module ignoré")
                all_results.append({
                    "module": info["name"],
                    "target": target,
                    "findings": [],
                    "error": f"Outils manquants: {', '.join(missing)}"
                })
                continue

            # Exécuter le module
            result = mod.run(target, output_dir, options)
            if result:
                all_results.append(result)

        except KeyboardInterrupt:
            print(f"\n  {Colors.yellow('[!]')} Module interrompu. Continuer? (O/n) ", end="")
            try:
                if input().strip().lower() in ("n", "non", "no"):
                    break
            except EOFError:
                break
        except Exception as e:
            print_status("error", f"Erreur module {info['name']}: {str(e)}")
            all_results.append({
                "module": info["name"],
                "target": target,
                "findings": [],
                "error": str(e)
            })

    # Résumé final
    print_section("Résumé")
    total_findings = sum(len(r.get("findings", [])) for r in all_results)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in all_results:
        for f in r.get("findings", []):
            sev = f.get("type", "info").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

    print(f"  {Colors.bold('Findings totaux:')} {total_findings}")
    print(f"  {Colors.RED}  Critical: {severity_counts['critical']}{Colors.RESET}")
    print(f"  {Colors.RED}  High:     {severity_counts['high']}{Colors.RESET}")
    print(f"  {Colors.YELLOW}  Medium:   {severity_counts['medium']}{Colors.RESET}")
    print(f"  {Colors.BLUE}  Low:      {severity_counts['low']}{Colors.RESET}")
    print(f"  {Colors.GREEN}  Info:     {severity_counts['info']}{Colors.RESET}")
    print()

    # Demander le format de rapport
    print(f"  {Colors.bold('Format du rapport :')}\n")
    print(f"  {Colors.cyan('[1]')} HTML  (rapport visuel complet)")
    print(f"  {Colors.cyan('[2]')} Markdown (rapport texte)")
    print(f"  {Colors.cyan('[3]')} JSON  (données brutes)")
    print(f"  {Colors.cyan('[4]')} Tous les formats")
    print(f"  {Colors.cyan('[0]')} Pas de rapport")
    print()

    try:
        fmt_choice = input(f"  {Colors.cyan('[>]')} Choix: ").strip()
    except (EOFError, KeyboardInterrupt):
        fmt_choice = "0"

    formats_map = {
        "1": [("html", "HTML")],
        "2": [("markdown", "Markdown")],
        "3": [("json", "JSON")],
        "4": [("html", "HTML"), ("markdown", "Markdown"), ("json", "JSON")],
    }

    if fmt_choice in formats_map:
        for fmt, fmt_name in formats_map[fmt_choice]:
            filepath = generate_report(all_results, target, output_dir, fmt)
            print_status("ok", f"Rapport {fmt_name}: {filepath}")
    elif fmt_choice != "0":
        print_status("info", "Pas de rapport généré")

    print(f"\n  {Colors.bold(f'Tous les résultats dans: {output_dir}')}\n")
    return all_results


def get_options():
    """Collecte les options supplémentaires."""
    options = {}

    # WPScan API token
    wp_token = os.environ.get("WPSCAN_API_TOKEN", "")
    if wp_token:
        options["wpscan_token"] = wp_token

    return options


def main():
    """Point d'entrée principal."""
    clear_screen()
    banner()
    check_root()

    while True:
        display_menu()

        try:
            choice = input(f"  {Colors.cyan('[>]')} Choix: ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n\n  {Colors.yellow('[!]')} Au revoir!\n")
            break

        if choice == "0":
            print(f"\n  {Colors.yellow('[!]')} Au revoir!\n")
            break

        # Choix nécessitant une cible
        if choice in ("1", "2", "3", "4", "5", "6"):
            try:
                target = input(f"\n  {Colors.cyan('[>]')} Cible (domaine ou IP): ").strip()
            except (EOFError, KeyboardInterrupt):
                continue

            target = validate_target(target)
            if not target:
                print_status("error", "Cible invalide")
                continue

            options = get_options()

            if choice == "1":
                modules = list(range(1, 25))
            elif choice == "2":
                modules = [1, 2, 3, 4, 5]
            elif choice == "3":
                modules = [3, 4, 6, 7, 8, 9, 10, 16, 17, 18]
            elif choice == "4":
                modules = [1, 2, 5, 13, 14]
            elif choice == "5":
                modules = [1, 11, 12, 15]
            elif choice == "6":
                modules = select_modules()
                if not modules:
                    print_status("error", "Aucun module sélectionné")
                    continue

            print(f"\n  {Colors.bold(f'Modules sélectionnés: {modules}')}")
            if ask_yes_no("Lancer le scan?"):
                run_modules(target, modules, options)

        elif choice == "7":
            display_modules()

        elif choice == "8":
            check_dependencies()

        else:
            print_status("error", "Choix invalide")

        input(f"\n  {Colors.DIM}Appuyez sur Entrée pour continuer...{Colors.RESET}")
        clear_screen()
        banner()


if __name__ == "__main__":
    main()
