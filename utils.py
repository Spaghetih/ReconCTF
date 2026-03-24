#!/usr/bin/env python3
"""Utilitaires communs pour ReconCTF."""

import subprocess
import shutil
import sys
import os
import re
import json
from datetime import datetime
from config import Colors


def banner():
    """Affiche le banner du tool."""
    art = f"""{Colors.CYAN}{Colors.BOLD}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗     ██████╗████████╗███████╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║    ██╔════╝╚══██╔══╝██╔════╝
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║    ██║        ██║   █████╗
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║    ██║        ██║   ██╔══╝
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║    ╚██████╗   ██║   ██║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝     ╚═════╝   ╚═╝   ╚═╝
{Colors.RESET}
  {Colors.bold("ReconCTF")} - {Colors.DIM}Automated Reconnaissance for CTF{Colors.RESET}
  {Colors.DIM}v1.0 | github.com/your-repo/reconctf{Colors.RESET}
"""
    print(art)


def check_root():
    """Vérifie si l'utilisateur est root."""
    if os.geteuid() != 0:
        print(f"\n  {Colors.yellow('[!]')} Certains modules nécessitent les droits root.")
        print(f"  {Colors.yellow('[!]')} Lancez avec: {Colors.bold('sudo python3 main.py')}\n")
        return False
    return True


def check_tool(tool_name):
    """Vérifie si un outil est installé."""
    return shutil.which(tool_name) is not None


def check_tools_for_module(tools):
    """Vérifie une liste d'outils, retourne les manquants."""
    missing = [t for t in tools if not check_tool(t)]
    return missing


def run_command(cmd, timeout=120, shell=False, verbose=True):
    """Exécute une commande et retourne stdout, stderr, returncode."""
    if verbose:
        print(f"  {Colors.DIM}$ {cmd if isinstance(cmd, str) else ' '.join(cmd)}{Colors.RESET}")
    try:
        result = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", f"[TIMEOUT] Commande expirée après {timeout}s", -1
    except FileNotFoundError:
        return "", f"[ERROR] Commande non trouvée: {cmd[0] if isinstance(cmd, list) else cmd}", -1
    except Exception as e:
        return "", f"[ERROR] {str(e)}", -1


def print_section(title):
    """Affiche un titre de section."""
    width = 70
    print(f"\n  {Colors.CYAN}{'═' * width}{Colors.RESET}")
    print(f"  {Colors.CYAN}{Colors.BOLD}  {title}{Colors.RESET}")
    print(f"  {Colors.CYAN}{'═' * width}{Colors.RESET}\n")


def print_finding(severity, text):
    """Affiche un finding avec couleur selon la sévérité."""
    icons = {
        "critical": f"{Colors.RED}[CRITICAL]{Colors.RESET}",
        "high":     f"{Colors.RED}[HIGH]{Colors.RESET}",
        "medium":   f"{Colors.YELLOW}[MEDIUM]{Colors.RESET}",
        "low":      f"{Colors.BLUE}[LOW]{Colors.RESET}",
        "info":     f"{Colors.GREEN}[INFO]{Colors.RESET}",
    }
    icon = icons.get(severity, icons["info"])
    print(f"    {icon} {text}")


def print_status(status, text):
    """Affiche un message de statut."""
    icons = {
        "ok":      f"{Colors.GREEN}[+]{Colors.RESET}",
        "warn":    f"{Colors.YELLOW}[!]{Colors.RESET}",
        "error":   f"{Colors.RED}[-]{Colors.RESET}",
        "info":    f"{Colors.BLUE}[*]{Colors.RESET}",
        "run":     f"{Colors.MAGENTA}[~]{Colors.RESET}",
    }
    icon = icons.get(status, icons["info"])
    print(f"  {icon} {text}")


def validate_target(target):
    """Valide et normalise la cible."""
    target = target.strip()
    if not target:
        return None
    # Supprime le protocole pour obtenir le domaine/IP
    domain = re.sub(r'^https?://', '', target).split('/')[0].split(':')[0]
    return domain


def get_base_url(target, port=None):
    """Construit l'URL de base à partir d'une cible."""
    if target.startswith(("http://", "https://")):
        return target.rstrip("/")
    if port == 443:
        return f"https://{target}"
    return f"http://{target}"


def save_module_output(output_dir, module_name, data):
    """Sauvegarde les résultats d'un module en JSON."""
    filepath = os.path.join(output_dir, f"{module_name}.json")
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    return filepath


def ask_yes_no(question, default=True):
    """Pose une question oui/non."""
    suffix = "[O/n]" if default else "[o/N]"
    answer = input(f"  {Colors.CYAN}[?]{Colors.RESET} {question} {suffix} ").strip().lower()
    if not answer:
        return default
    return answer in ("o", "oui", "y", "yes")


def clear_screen():
    """Efface l'écran."""
    os.system("clear")
