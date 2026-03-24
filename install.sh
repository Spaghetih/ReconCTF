#!/bin/bash
#===============================================================================
# ReconCTF - Script d'installation des dépendances pour Kali Linux
#===============================================================================

set -e

RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
CYAN='\033[96m'
BOLD='\033[1m'
RESET='\033[0m'

echo -e "${CYAN}${BOLD}"
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║        ReconCTF - Installation                   ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo -e "${RESET}"

# Vérifier root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Ce script doit être lancé en root (sudo)${RESET}"
    exit 1
fi

echo -e "${CYAN}[*] Mise à jour des paquets...${RESET}"
apt update -y

echo -e "\n${CYAN}[*] Installation des outils APT...${RESET}"
apt install -y \
    whois \
    dnsutils \
    nmap \
    curl \
    whatweb \
    wafw00f \
    sslscan \
    wpscan \
    nikto \
    ffuf \
    nuclei \
    gobuster \
    hydra \
    snmp \
    smbclient \
    enum4linux \
    dnsrecon \
    fierce \
    sqlmap \
    theharvester \
    seclists \
    exploitdb \
    python3-pip \
    golang-go \
    chromium \
    2>/dev/null || true

echo -e "\n${CYAN}[*] Installation des outils pip...${RESET}"
pip3 install --break-system-packages \
    arjun \
    droopescan \
    git-dumper \
    2>/dev/null || pip3 install arjun droopescan git-dumper 2>/dev/null || true

echo -e "\n${CYAN}[*] Installation de subfinder...${RESET}"
if ! command -v subfinder &>/dev/null; then
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null || true
    cp ~/go/bin/subfinder /usr/local/bin/ 2>/dev/null || true
fi

echo -e "\n${CYAN}[*] Installation de nuclei (mise à jour)...${RESET}"
if ! command -v nuclei &>/dev/null; then
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null || true
    cp ~/go/bin/nuclei /usr/local/bin/ 2>/dev/null || true
fi

echo -e "\n${CYAN}[*] Installation de gowitness...${RESET}"
if ! command -v gowitness &>/dev/null; then
    go install github.com/sensepost/gowitness@latest 2>/dev/null || true
    cp ~/go/bin/gowitness /usr/local/bin/ 2>/dev/null || true
fi

echo -e "\n${CYAN}[*] Installation de enum4linux-ng...${RESET}"
if ! command -v enum4linux-ng &>/dev/null; then
    pip3 install --break-system-packages enum4linux-ng 2>/dev/null || \
    pip3 install enum4linux-ng 2>/dev/null || true
fi

echo -e "\n${CYAN}[*] Installation de CMSeek...${RESET}"
if ! command -v cmseek &>/dev/null; then
    pip3 install --break-system-packages cmseek 2>/dev/null || \
    pip3 install cmseek 2>/dev/null || true
fi

echo -e "\n${CYAN}[*] Mise à jour des templates Nuclei...${RESET}"
nuclei -update-templates 2>/dev/null || true

echo -e "\n${CYAN}[*] Mise à jour de SearchSploit...${RESET}"
searchsploit -u 2>/dev/null || true

echo -e "\n${CYAN}[*] Vérification SecLists...${RESET}"
if [ ! -d "/usr/share/seclists" ]; then
    echo -e "${YELLOW}[!] SecLists non trouvé, installation...${RESET}"
    apt install -y seclists 2>/dev/null || true
fi

# Vérification finale
echo -e "\n${CYAN}${BOLD}╔══════════════════════════════════════════════════╗${RESET}"
echo -e "${CYAN}${BOLD}║        Vérification des installations             ║${RESET}"
echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════╝${RESET}\n"

TOOLS=(
    whois dig nmap curl whatweb wafw00f sslscan wpscan nikto ffuf
    nuclei gobuster hydra snmpwalk enum4linux dnsrecon fierce sqlmap
    theHarvester subfinder searchsploit arjun git-dumper droopescan
    gowitness cmseek enum4linux-ng
)

OK=0
FAIL=0
for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        echo -e "  ${GREEN}[+]${RESET} $tool"
        ((OK++))
    else
        echo -e "  ${RED}[-]${RESET} $tool"
        ((FAIL++))
    fi
done

echo -e "\n${GREEN}[+] ${OK} outil(s) installé(s)${RESET}"
if [ $FAIL -gt 0 ]; then
    echo -e "${YELLOW}[!] ${FAIL} outil(s) manquant(s) (certains sont optionnels)${RESET}"
fi

echo -e "\n${GREEN}${BOLD}Installation terminée!${RESET}"
echo -e "${CYAN}Lancez ReconCTF avec: ${BOLD}sudo python3 main.py${RESET}\n"
