#!/usr/bin/env python3
"""Générateur de rapports ReconCTF - HTML, Markdown, JSON."""

import json
import os
from datetime import datetime
from config import Colors


def generate_report(all_results, target, output_dir, fmt="html"):
    """Génère le rapport dans le format demandé."""
    if fmt == "html":
        return _generate_html(all_results, target, output_dir)
    elif fmt == "markdown":
        return _generate_markdown(all_results, target, output_dir)
    elif fmt == "json":
        return _generate_json(all_results, target, output_dir)


def _count_findings(all_results):
    """Compte les findings par sévérité."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for module_results in all_results:
        for finding in module_results.get("findings", []):
            severity = finding.get("type", "info").lower()
            if severity in counts:
                counts[severity] += 1
    return counts


def _generate_json(all_results, target, output_dir):
    """Génère un rapport JSON."""
    report = {
        "tool": "ReconCTF",
        "version": "1.0",
        "target": target,
        "date": datetime.now().isoformat(),
        "summary": _count_findings(all_results),
        "modules": all_results,
    }
    filepath = os.path.join(output_dir, "report.json")
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    return filepath


def _generate_markdown(all_results, target, output_dir):
    """Génère un rapport Markdown."""
    counts = _count_findings(all_results)
    lines = []

    lines.append(f"# ReconCTF - Rapport de Reconnaissance")
    lines.append(f"")
    lines.append(f"**Cible:** `{target}`")
    lines.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"")

    # Résumé
    lines.append(f"## Résumé")
    lines.append(f"")
    lines.append(f"| Sévérité | Nombre |")
    lines.append(f"|----------|--------|")
    lines.append(f"| Critical | {counts['critical']} |")
    lines.append(f"| High | {counts['high']} |")
    lines.append(f"| Medium | {counts['medium']} |")
    lines.append(f"| Low | {counts['low']} |")
    lines.append(f"| Info | {counts['info']} |")
    lines.append(f"| **Total** | **{sum(counts.values())}** |")
    lines.append(f"")

    # Modules
    for module_results in all_results:
        module_name = module_results.get("module", "Unknown")
        findings = module_results.get("findings", [])

        lines.append(f"## {module_name}")
        lines.append(f"")

        if not findings:
            lines.append(f"_Aucun finding._")
            lines.append(f"")
            continue

        lines.append(f"| Sévérité | Détail |")
        lines.append(f"|----------|--------|")
        for finding in findings:
            severity = finding.get("type", "info").upper()
            detail = finding.get("detail", "").replace("|", "\\|")
            lines.append(f"| {severity} | {detail} |")
        lines.append(f"")

    lines.append(f"---")
    lines.append(f"_Généré par ReconCTF v1.0_")

    filepath = os.path.join(output_dir, "report.md")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return filepath


def _generate_html(all_results, target, output_dir):
    """Génère un rapport HTML."""
    counts = _count_findings(all_results)

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ReconCTF - Rapport | {target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #0a0e17;
            color: #c9d1d9;
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{
            background: linear-gradient(135deg, #161b22, #1a2332);
            border: 1px solid #30363d;
            border-radius: 12px;
            padding: 30px;
            margin-bottom: 20px;
            text-align: center;
        }}
        header h1 {{
            color: #58a6ff;
            font-size: 2em;
            margin-bottom: 10px;
        }}
        header .target {{ color: #f0883e; font-size: 1.2em; }}
        header .date {{ color: #8b949e; margin-top: 5px; }}
        .summary {{
            display: flex;
            gap: 15px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }}
        .stat-card {{
            flex: 1;
            min-width: 150px;
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 20px;
            text-align: center;
        }}
        .stat-card .number {{ font-size: 2.5em; font-weight: bold; }}
        .stat-card .label {{ color: #8b949e; font-size: 0.9em; text-transform: uppercase; }}
        .stat-critical .number {{ color: #f85149; }}
        .stat-high .number {{ color: #f0883e; }}
        .stat-medium .number {{ color: #d29922; }}
        .stat-low .number {{ color: #58a6ff; }}
        .stat-info .number {{ color: #3fb950; }}
        .module {{
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            margin-bottom: 15px;
            overflow: hidden;
        }}
        .module-header {{
            background: #1a2332;
            padding: 15px 20px;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .module-header:hover {{ background: #1f2937; }}
        .module-header h2 {{ color: #58a6ff; font-size: 1.1em; }}
        .module-header .badge {{
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: bold;
        }}
        .module-body {{ padding: 15px 20px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 10px 0;
        }}
        th {{
            background: #1a2332;
            padding: 10px 15px;
            text-align: left;
            color: #58a6ff;
            font-weight: 600;
        }}
        td {{
            padding: 8px 15px;
            border-bottom: 1px solid #21262d;
            word-break: break-word;
        }}
        tr:hover td {{ background: #161b22; }}
        .sev-critical {{ color: #f85149; font-weight: bold; }}
        .sev-high {{ color: #f0883e; font-weight: bold; }}
        .sev-medium {{ color: #d29922; }}
        .sev-low {{ color: #58a6ff; }}
        .sev-info {{ color: #3fb950; }}
        footer {{
            text-align: center;
            color: #8b949e;
            padding: 30px;
            font-size: 0.9em;
        }}
        .toggle {{ color: #8b949e; font-size: 1.2em; }}
        .collapsible {{ display: block; }}
        .collapsed {{ display: none; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>ReconCTF</h1>
            <div class="target">{target}</div>
            <div class="date">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </header>

        <div class="summary">
            <div class="stat-card stat-critical">
                <div class="number">{counts['critical']}</div>
                <div class="label">Critical</div>
            </div>
            <div class="stat-card stat-high">
                <div class="number">{counts['high']}</div>
                <div class="label">High</div>
            </div>
            <div class="stat-card stat-medium">
                <div class="number">{counts['medium']}</div>
                <div class="label">Medium</div>
            </div>
            <div class="stat-card stat-low">
                <div class="number">{counts['low']}</div>
                <div class="label">Low</div>
            </div>
            <div class="stat-card stat-info">
                <div class="number">{counts['info']}</div>
                <div class="label">Info</div>
            </div>
        </div>
"""

    # Modules
    for module_results in all_results:
        module_name = module_results.get("module", "Unknown")
        findings = module_results.get("findings", [])
        badge_count = len(findings)
        badge_color = "#3fb950" if badge_count == 0 else "#f0883e" if badge_count < 5 else "#f85149"

        html += f"""
        <div class="module">
            <div class="module-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
                <h2>{module_name}</h2>
                <span class="badge" style="background: {badge_color}; color: #fff;">{badge_count} finding(s)</span>
            </div>
            <div class="module-body collapsible">
"""
        if findings:
            html += """                <table>
                    <thead><tr><th>Sev</th><th>Detail</th></tr></thead>
                    <tbody>
"""
            for finding in findings:
                severity = finding.get("type", "info").lower()
                detail = finding.get("detail", "").replace("<", "&lt;").replace(">", "&gt;")
                html += f'                        <tr><td class="sev-{severity}">{severity.upper()}</td><td>{detail}</td></tr>\n'

            html += """                    </tbody>
                </table>
"""
        else:
            html += "                <p>Aucun finding.</p>\n"

        html += """            </div>
        </div>
"""

    html += """
        <footer>
            ReconCTF v1.0 - Automated Reconnaissance for CTF
        </footer>
    </div>
</body>
</html>"""

    filepath = os.path.join(output_dir, "report.html")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)
    return filepath
