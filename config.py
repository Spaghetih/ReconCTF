#!/usr/bin/env python3
"""Configuration et constantes pour ReconCTF."""

import os
from datetime import datetime

# === Chemins ===
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
WORDLISTS_DIR = os.path.join(BASE_DIR, "wordlists")

# Wordlists par défaut - SecLists (Kali: /usr/share/seclists/)
WORDLIST_DIR_FUZZ = "/usr/share/seclists/Discovery/Web-Content/common.txt"
WORDLIST_DIR_MEDIUM = "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
WORDLIST_DNS = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
WORDLIST_DNS_LARGE = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt"
WORDLIST_VHOST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
WORDLIST_PASSWORDS = "/usr/share/seclists/Passwords/Common-Credentials/top-1000.txt"
WORDLIST_PASSWORDS_LARGE = "/usr/share/wordlists/rockyou.txt"
WORDLIST_USERS = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
WORDLIST_PARAMS = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
WORDLIST_LFI = "/usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt"
WORDLIST_SQLI = "/usr/share/seclists/Fuzzing/SQLi/Generic-SQLi.txt"

# === Timeouts (secondes) ===
TIMEOUT_SHORT = 30
TIMEOUT_MEDIUM = 120
TIMEOUT_LONG = 600
TIMEOUT_VERY_LONG = 1200

# === Fichiers sensibles à tester (module 10) ===
SENSITIVE_FILES = [
    ".env", ".env.bak", ".env.old", ".env.production",
    ".git/config", ".git/HEAD", ".gitignore",
    ".htaccess", ".htpasswd",
    "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
    "config.php", "config.php.bak", "configuration.php",
    "database.yml", "database.yml.bak",
    ".DS_Store", "Thumbs.db",
    "robots.txt", "sitemap.xml", "crossdomain.xml",
    "phpinfo.php", "info.php", "test.php",
    "server-status", "server-info",
    "debug.log", "error.log", "access.log",
    "backup.sql", "dump.sql", "database.sql", "db.sql",
    "backup.zip", "backup.tar.gz", "site.zip",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "Gemfile", "Gemfile.lock", "Makefile", "Dockerfile",
    ".dockerenv", "docker-compose.yml",
    "web.config", "elmah.axd",
    "id_rsa", "id_dsa", ".ssh/authorized_keys",
    "etc/passwd", "etc/shadow",
    ".svn/entries", ".svn/wc.db",
    ".hg/store", ".bzr/README",
    "WEB-INF/web.xml", "META-INF/MANIFEST.MF",
    "actuator", "actuator/env", "actuator/health",
    "api/swagger.json", "swagger.json", "openapi.json",
    ".well-known/security.txt",
    "crossdomain.xml", "clientaccesspolicy.xml",
    "feed", "feed/atom", "feed/rss",
]

# === Headers de sécurité à vérifier (module 3) ===
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

# === Couleurs ANSI ===
class Colors:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @staticmethod
    def red(text): return f"{Colors.RED}{text}{Colors.RESET}"
    @staticmethod
    def green(text): return f"{Colors.GREEN}{text}{Colors.RESET}"
    @staticmethod
    def yellow(text): return f"{Colors.YELLOW}{text}{Colors.RESET}"
    @staticmethod
    def blue(text): return f"{Colors.BLUE}{text}{Colors.RESET}"
    @staticmethod
    def magenta(text): return f"{Colors.MAGENTA}{text}{Colors.RESET}"
    @staticmethod
    def cyan(text): return f"{Colors.CYAN}{text}{Colors.RESET}"
    @staticmethod
    def bold(text): return f"{Colors.BOLD}{text}{Colors.RESET}"


# === Liste des modules ===
MODULES = {
    1:  {"name": "DNS & WHOIS",           "tool": "whois + dig",        "desc": "WHOIS, DNS records, zone transfer"},
    2:  {"name": "Port Scan",             "tool": "nmap",               "desc": "Scan ports + versions services"},
    3:  {"name": "HTTP Headers",          "tool": "curl + whatweb",     "desc": "Headers HTTP, technologies, cookies"},
    4:  {"name": "WAF Detection",         "tool": "wafw00f",           "desc": "Détection de WAF"},
    5:  {"name": "SSL/TLS Analysis",      "tool": "sslscan + nmap",    "desc": "Certificats, ciphers faibles"},
    6:  {"name": "WordPress Scan",        "tool": "wpscan + curl",     "desc": "WPScan + enum API REST"},
    7:  {"name": "Vuln Scan",             "tool": "nikto",             "desc": "Scan vulnérabilités web"},
    8:  {"name": "Directory Fuzzing",     "tool": "ffuf",              "desc": "Fuzzing répertoires/fichiers cachés"},
    9:  {"name": "CVE Scan",              "tool": "nuclei",            "desc": "Scan CVE automatisé"},
    10: {"name": "Sensitive Files",       "tool": "curl",              "desc": "Détection 40+ fichiers sensibles"},
    11: {"name": "Subdomain Enum",        "tool": "subfinder + amass", "desc": "Énumération sous-domaines"},
    12: {"name": "OSINT",                 "tool": "theHarvester",      "desc": "Emails, noms, sous-domaines"},
    13: {"name": "SMB Enum",              "tool": "enum4linux-ng",     "desc": "Énumération SMB/NetBIOS"},
    14: {"name": "SNMP Enum",             "tool": "snmpwalk",          "desc": "Énumération SNMP"},
    15: {"name": "DNS Bruteforce",        "tool": "dnsrecon + fierce",  "desc": "Brute-force DNS sous-domaines"},
    16: {"name": "SQL Injection",         "tool": "sqlmap",            "desc": "Détection SQLi automatique"},
    17: {"name": "Param Discovery",       "tool": "arjun",             "desc": "Découverte paramètres HTTP cachés"},
    18: {"name": "JS Analysis",           "tool": "linkfinder",        "desc": "Endpoints et secrets dans JS"},
    19: {"name": "Git Dump",              "tool": "git-dumper",        "desc": "Dump repo .git exposé"},
    20: {"name": "CMS Detection",         "tool": "droopescan + cmseek", "desc": "CMS autres que WordPress"},
    21: {"name": "Exploit Search",        "tool": "searchsploit",      "desc": "Recherche exploits ExploitDB"},
    22: {"name": "Bruteforce",            "tool": "hydra",             "desc": "Brute-force services (SSH, FTP…)"},
    23: {"name": "VHost Enum",            "tool": "gobuster",          "desc": "Énumération virtual hosts"},
    24: {"name": "Screenshots",           "tool": "gowitness",         "desc": "Screenshots automatiques web"},
}


def get_output_dir(target):
    """Crée et retourne le dossier de sortie pour une cible."""
    safe_name = target.replace("://", "_").replace("/", "_").replace(":", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(OUTPUT_DIR, f"{safe_name}_{timestamp}")
    os.makedirs(path, exist_ok=True)
    return path
