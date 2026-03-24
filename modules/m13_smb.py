#!/usr/bin/env python3
"""Module 13 : SMB Enumeration - enum4linux-ng."""

from utils import run_command, print_section, print_status, print_finding, save_module_output
from config import TIMEOUT_LONG


REQUIRED_TOOLS = ["enum4linux-ng"]
FALLBACK_TOOLS = ["enum4linux"]


def run(target, output_dir, options=None):
    """Énumération SMB/NetBIOS."""
    print_section("Module 13 : SMB Enumeration")
    results = {"module": "smb_enum", "target": target, "findings": []}

    # Vérifier si SMB est accessible (port 445)
    print_status("run", "Vérification port SMB (445)...")
    stdout, _, rc = run_command(
        ["nmap", "-p", "445", "--open", "-Pn", target],
        timeout=30
    )
    if "445" not in (stdout or "") or "open" not in (stdout or ""):
        print_status("info", "Port 445 fermé. Module ignoré.")
        results["smb_open"] = False
        save_module_output(output_dir, "m13_smb", results)
        return results

    results["smb_open"] = True

    # --- enum4linux-ng ---
    from utils import check_tool
    tool = "enum4linux-ng" if check_tool("enum4linux-ng") else "enum4linux"

    print_status("run", f"{tool}: {target}")
    if tool == "enum4linux-ng":
        stdout, stderr, rc = run_command(
            ["enum4linux-ng", "-A", target, "-oJ", f"{output_dir}/enum4linux"],
            timeout=TIMEOUT_LONG
        )
    else:
        stdout, stderr, rc = run_command(
            ["enum4linux", "-a", target],
            timeout=TIMEOUT_LONG
        )

    if rc == 0 or stdout:
        results["raw_output"] = stdout
        for line in stdout.splitlines():
            line_s = line.strip()
            # Shares
            if "Disk" in line_s or "IPC" in line_s or "Print" in line_s:
                if "\\" in line_s or "/" in line_s:
                    print_finding("info", f"Share: {line_s}")
                    results["findings"].append({"type": "info", "detail": f"Share: {line_s}"})

            # Users
            if "username:" in line_s.lower() or "user:" in line_s.lower():
                print_finding("info", f"User: {line_s}")
                results["findings"].append({"type": "info", "detail": line_s})

            # Null session
            if "null session" in line_s.lower() and "allowed" in line_s.lower():
                print_finding("high", "Session nulle autorisée!")
                results["findings"].append({"type": "high", "detail": "Null session allowed"})

            # Guest access
            if "guest" in line_s.lower() and ("allowed" in line_s.lower() or "enabled" in line_s.lower()):
                print_finding("medium", f"Accès guest: {line_s}")
                results["findings"].append({"type": "medium", "detail": line_s})
    else:
        print_status("error", f"{tool} échoué: {stderr[:200]}")

    save_module_output(output_dir, "m13_smb", results)
    return results
