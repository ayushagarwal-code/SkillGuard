"""Export SkillGuard audit results as CSP-clean HTML, Markdown PR Summary, JSON, SARIF 2.1.0, and CSV."""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
from typing import Dict, List

from . import __version__
from .rules import list_all_rules

REPORT_CSS = """
:root{--bg:#f7f6f3;--surface:#ffffff;--surface2:#efede8;--border:#d6d2c9;--text:#18181b;--muted:#52525b;--safe:#047857;--safe-bg:#ecfdf5;--review:#92400e;--review-bg:#fef3c7;--danger:#b91c1c;--danger-bg:#fef2f2;--accent:#4338ca;--sky:#0369a1;}
*{box-sizing:border-box}
body{margin:0;padding:32px 20px;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
.wrap{max-width:1040px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;padding:24px;background:var(--surface);border:1px solid var(--border);border-radius:12px;margin-bottom:20px}
h1{margin:0 0 6px;font-size:24px}
h2{margin:24px 0 10px;font-size:16px;border-bottom:1px solid var(--border);padding-bottom:6px}
.meta{color:var(--muted);font-size:13px;word-break:break-word}
.score-box{text-align:right;min-width:160px}
.score{font-size:40px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;margin-top:6px}
.verdict-safe,.sev-low,.sev-info{background:var(--safe-bg);color:var(--safe)}
.verdict-review,.sev-medium{background:var(--review-bg);color:var(--review)}
.verdict-danger,.sev-critical,.sev-high{background:var(--danger-bg);color:var(--danger)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.chip{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:6px 12px;font-size:12px}
.chip strong{color:var(--sky);font-variant-numeric:tabular-nums}
.kpi{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px}
.card .lbl{font-size:12px;color:var(--muted)}
.card .val{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;font-size:13px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--surface2);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}
tr:last-child td{border-bottom:none}
code,pre{font-family:ui-monospace,'Cascadia Code',Menlo,Consolas,monospace;font-size:12px}
pre{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:10px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;margin:6px 0 0}
.rem{font-size:12px;color:var(--muted);margin-top:6px}
.rem b{color:var(--text)}
.sup{opacity:.72}
footer{margin-top:28px;font-size:12px;color:var(--muted);text-align:center}
""".strip()

REPORT_CSS_SHA256 = base64.b64encode(hashlib.sha256(REPORT_CSS.encode("utf-8")).digest()).decode("ascii")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236)."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_json(result: Dict[str, object]) -> str:
    """Serialize scan result as formatted JSON."""
    return json.dumps(result, indent=2, ensure_ascii=False)


def export_csv(result: Dict[str, object]) -> str:
    """Serialize findings as formula-safe CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "rule_id",
        "severity",
        "category",
        "permission",
        "status",
        "file",
        "line",
        "title",
        "snippet",
        "why_it_matters",
        "what_to_check",
        "safer_alternative",
        "fingerprint",
        "suppression_reason",
    ])
    for f in result.get("findings", []):
        if not isinstance(f, dict):
            continue
        writer.writerow([
            _safe_csv_cell(f.get("rule_id", "")),
            _safe_csv_cell(f.get("severity", "")),
            _safe_csv_cell(f.get("category_label", f.get("category", ""))),
            _safe_csv_cell(f.get("permission", "")),
            _safe_csv_cell("suppressed" if f.get("suppressed") else "active"),
            _safe_csv_cell(f.get("file", "")),
            _safe_csv_cell(f.get("line", 0)),
            _safe_csv_cell(f.get("title", "")),
            _safe_csv_cell(f.get("snippet", "")),
            _safe_csv_cell(f.get("why_it_matters", f.get("explanation", ""))),
            _safe_csv_cell(f.get("what_to_check", "")),
            _safe_csv_cell(f.get("safer_alternative", f.get("remediation", ""))),
            _safe_csv_cell(f.get("fingerprint", "")),
            _safe_csv_cell(f.get("suppression_reason", "")),
        ])
    return buf.getvalue()


def export_markdown(result: Dict[str, object]) -> str:
    """Generate a concise GitHub-ready Markdown PR summary."""
    target = str(result.get("target_name", "unnamed"))
    score = int(result.get("trust_score", 0))
    verdict = str(result.get("verdict_label", "Review First"))
    policy = str(result.get("policy_label", result.get("policy_profile", "Balanced (Default)")))
    pkg_hash = str(result.get("package_sha256", ""))[:16]
    sev = result.get("active_severity_counts") or result.get("severity_counts") or {}
    lines: List[str] = [
        f"## SkillGuard Security Audit — `{target}`",
        "",
        f"**Verdict:** {verdict} · **Trust Score:** `{score}/100` · **Policy:** {policy}",
        f"**Package Integrity SHA-256:** `{pkg_hash}...` · **Files Scanned:** {result.get('files_scanned', 0)}",
        "",
        "| Critical | High | Medium | Low | Active | Suppressed |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {sev.get('critical', 0)} | {sev.get('high', 0)} | {sev.get('medium', 0)} | {sev.get('low', 0)} "
        f"| {result.get('active_findings', 0)} | {result.get('suppressed_findings', 0)} |",
        "",
    ]
    findings = [f for f in result.get("findings", []) if isinstance(f, dict) and not f.get("suppressed")]
    if findings:
        lines.append("### Top Active Findings")
        lines.append("")
        lines.append("| Severity | Rule | Location | Summary |")
        lines.append("| --- | --- | --- | --- |")
        for f in findings[:25]:
            loc = f"`{str(f.get('file', '')).replace('|', '/')}:{f.get('line', 0)}`"
            title = str(f.get("title", "")).replace("|", "/")
            lines.append(f"| `{str(f.get('severity', '')).upper()}` | `{f.get('rule_id', '')}` | {loc} | {title} |")
        if len(findings) > 25:
            lines.append(f"\n_...and {len(findings) - 25} additional active finding(s)._")
    else:
        lines.append("No active findings detected.")
    lines.append("")
    lines.append(f"_Generated offline by SkillGuard v{__version__}._")
    return "\n".join(lines) + "\n"


def _sarif_level(severity: str) -> str:
    sev = str(severity or "").lower()
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def export_sarif(result: Dict[str, object]) -> str:
    """Export findings as valid OASIS SARIF 2.1.0 JSON for GitHub Code Scanning / CI."""
    known_rules = {r["rule_id"]: r for r in list_all_rules()}
    used_rule_ids: Dict[str, Dict[str, object]] = {}
    sarif_results: List[Dict[str, object]] = []

    for f in result.get("findings", []):
        if not isinstance(f, dict):
            continue
        rid = str(f.get("rule_id", "CUSTOM-000"))
        if rid not in used_rule_ids:
            meta = known_rules.get(rid, {})
            used_rule_ids[rid] = {
                "id": rid,
                "name": str(meta.get("title") or f.get("title") or rid),
                "shortDescription": {"text": str(meta.get("title") or f.get("title") or rid)},
                "fullDescription": {"text": str(meta.get("explanation") or f.get("explanation") or "")},
                "help": {"text": str(meta.get("safer_alternative") or f.get("safer_alternative") or f.get("remediation") or "")},
                "defaultConfiguration": {"level": _sarif_level(str(f.get("severity", "medium")))},
                "properties": {
                    "category": str(f.get("category", "")),
                    "severity": str(f.get("severity", "medium")),
                    "permission": str(f.get("permission", "")),
                },
            }

        entry: Dict[str, object] = {
            "ruleId": rid,
            "level": _sarif_level(str(f.get("severity", "medium"))),
            "message": {
                "text": f"{f.get('title', rid)}: {f.get('why_it_matters') or f.get('explanation') or ''}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(f.get("file", "input"))},
                        "region": {"startLine": max(1, int(f.get("line", 1) or 1))},
                    }
                }
            ],
            "partialFingerprints": {
                "skillguard/v1": str(f.get("fingerprint", "")),
            },
        }
        if f.get("suppressed"):
            entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": str(f.get("suppression_reason", "Accepted false positive")),
                }
            ]
        sarif_results.append(entry)

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/ayushagarwal-code/SkillGuard",
                        "rules": list(used_rule_ids.values()),
                    }
                },
                "properties": {
                    "targetName": str(result.get("target_name", "")),
                    "trustScore": int(result.get("trust_score", 0)),
                    "verdict": str(result.get("verdict_label", "")),
                    "policyProfile": str(result.get("policy_profile", "balanced")),
                    "packageSha256": str(result.get("package_sha256", "")),
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def export_html(result: Dict[str, object]) -> str:
    """Render a standalone, strictly escaped HTML audit report with zero scripts and matching SHA-256 CSP."""
    e = html.escape
    target = e(str(result.get("target_name", "unnamed")))
    source_type = e(str(result.get("source_type", "text")))
    scanned_at = e(str(result.get("scanned_at", "")))
    policy_label = e(str(result.get("policy_label", result.get("policy_profile", "Balanced (Default)"))))
    score = int(result.get("trust_score", 0))
    verdict = e(str(result.get("verdict", "review")))
    verdict_label = e(str(result.get("verdict_label", "Review First")))
    pkg_sha = e(str(result.get("package_sha256", "")))
    sev = result.get("active_severity_counts") or result.get("severity_counts") or {}
    perms = result.get("permissions") or {}

    csp = (
        f"default-src 'none'; style-src 'sha256-{REPORT_CSS_SHA256}'; "
        "img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none';"
    )

    perm_chips = "".join(
        f'<span class="chip">{e(str(k))}: <strong>{int(v)}</strong></span>'
        for k, v in perms.items()
    )

    rows_html: List[str] = []
    for f in result.get("findings", []):
        if not isinstance(f, dict):
            continue
        f_sev = str(f.get("severity", "info")).lower()
        sup_cls = ' class="sup"' if f.get("suppressed") else ""
        sup_note = ""
        if f.get("suppressed"):
            sup_note = f'<div class="rem"><b>Suppressed:</b> {e(str(f.get("suppression_reason", "")))}</div>'
        rows_html.append(
            f"<tr{sup_cls}>"
            f'<td><span class="badge sev-{e(f_sev)}">{e(f_sev.upper())}</span></td>'
            f"<td><code>{e(str(f.get('rule_id', '')))}</code><div class=\"meta\">{e(str(f.get('category_label', '')))}</div></td>"
            f"<td><code>{e(str(f.get('file', '')))}:{int(f.get('line', 0))}</code></td>"
            f"<td><strong>{e(str(f.get('title', '')))}</strong>"
            f"<pre>{e(str(f.get('snippet', '')))}</pre>"
            f'<div class="rem"><b>Why it matters:</b> {e(str(f.get("why_it_matters", f.get("explanation", ""))))}</div>'
            f'<div class="rem"><b>What to check:</b> {e(str(f.get("what_to_check", "")))}</div>'
            f'<div class="rem"><b>Safer alternative:</b> {e(str(f.get("safer_alternative", f.get("remediation", ""))))}</div>'
            f"{sup_note}</td>"
            f"</tr>"
        )

    findings_block = (
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding &amp; Remediation</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
        if rows_html
        else '<div class="card">No findings detected across scanned files.</div>'
    )

    man_rows = "".join(
        f"<tr><td><code>{e(str(m.get('path', '')))}</code></td>"
        f"<td>{e(str(m.get('kind', '')))}</td>"
        f"<td>{int(m.get('size_bytes', 0))} B</td>"
        f"<td><code>{e(str(m.get('sha256', '')))}</code></td></tr>"
        for m in result.get("file_manifest", [])
        if isinstance(m, dict)
    )
    manifest_block = (
        "<table><thead><tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead>"
        f"<tbody>{man_rows}</tbody></table>"
        if man_rows
        else '<div class="card">No files recorded.</div>'
    )

    warnings = result.get("warnings") or []
    warnings_block = ""
    if warnings:
        items = "".join(f"<li>{e(str(w))}</li>" for w in warnings)
        warnings_block = f'<div class="card"><strong>Scan Warnings</strong><ul>{items}</ul></div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>SkillGuard Audit Report — {target}</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>SkillGuard Security Audit Report</h1>
      <div class="meta">Target: <strong>{target}</strong> &middot; Source: {source_type} &middot; Policy: {policy_label}</div>
      <div class="meta">Scanned: {scanned_at} &middot; Package SHA-256: <code>{pkg_sha}</code></div>
    </div>
    <div class="score-box">
      <div class="score">{score}</div>
      <div class="meta">Trust Score / 100</div>
      <span class="badge verdict-{verdict}">{verdict_label}</span>
    </div>
  </header>

  <section class="kpi">
    <div class="card"><div class="lbl">Active Findings</div><div class="val">{int(result.get('active_findings', 0))}</div></div>
    <div class="card"><div class="lbl">Critical / High</div><div class="val">{int(sev.get('critical', 0)) + int(sev.get('high', 0))}</div></div>
    <div class="card"><div class="lbl">Suppressed</div><div class="val">{int(result.get('suppressed_findings', 0))}</div></div>
    <div class="card"><div class="lbl">Files Scanned</div><div class="val">{int(result.get('files_scanned', 0))}</div></div>
  </section>

  {warnings_block}

  <h2>Permission Signals (Active)</h2>
  <div class="chips">{perm_chips}</div>

  <h2>Findings &amp; Remediation</h2>
  {findings_block}

  <h2>File Integrity SHA-256 Manifest</h2>
  {manifest_block}

  <footer>Generated offline by SkillGuard v{e(__version__)} &middot; Static analysis report &middot; Zero scripts executed</footer>
</div>
</body>
</html>
"""
