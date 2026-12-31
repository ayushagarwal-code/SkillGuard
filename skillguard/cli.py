"""Command-line interface for SkillGuard (cp1252-safe Windows & cross-platform output)."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __app_name__, __version__
from .report import export_csv, export_html, export_json, export_markdown, export_sarif
from .rules import DEFAULT_POLICY, POLICY_PROFILES, SEVERITY_ORDER
from .scanner import ScanError, scan_demo, scan_folder, scan_github_repo, scan_text
from .store import SkillGuardStore
from .web import DEFAULT_HOST, DEFAULT_PORT, create_app


def _safe_print(text: str = "", *, file=None) -> None:
    """Write text safely even on narrow cp1252 Windows consoles."""
    stream = file if file is not None else sys.stdout
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        stream.write(text + "\n")
    except UnicodeEncodeError:
        safe = (text + "\n").encode(encoding, errors="replace").decode(encoding, errors="replace")
        stream.write(safe)
    stream.flush()


def _format_table(result: Dict[str, object]) -> str:
    lines: List[str] = [
        f"{__app_name__} v{__version__} — Security Audit Summary",
        "-" * 60,
        f"Target      : {result.get('target_name', 'unnamed')} ({result.get('source_type', '')})",
        f"Policy      : {result.get('policy_label', result.get('policy_profile', DEFAULT_POLICY))}",
        f"Trust Score : {result.get('trust_score', 0)}/100  [{result.get('verdict_label', '')}]",
        f"Package SHA : {str(result.get('package_sha256', ''))[:24]}...",
        f"Files       : {result.get('files_scanned', 0)} total ({result.get('text_files_scanned', 0)} text, {result.get('binary_files_skipped', 0)} binary skipped)",
        f"Findings    : {result.get('active_findings', 0)} active / {result.get('suppressed_findings', 0)} suppressed",
        "-" * 60,
    ]
    findings = [f for f in result.get("findings", []) if isinstance(f, dict)]
    if not findings:
        lines.append("No findings detected.")
    else:
        for f in findings:
            flag = " [SUPPRESSED]" if f.get("suppressed") else ""
            sev = str(f.get("severity", "info")).upper()
            lines.append(
                f"[{sev:8s}] {f.get('rule_id', '')}  {f.get('file', '')}:{f.get('line', 0)} — {f.get('title', '')}{flag}"
            )
            snip = str(f.get("snippet", "")).strip()
            if snip:
                lines.append(f"           Snippet: {snip[:140]}")
            alt = str(f.get("safer_alternative", f.get("remediation", ""))).strip()
            if alt:
                lines.append(f"           Fix    : {alt[:140]}")
    for warn in result.get("warnings", []) or []:
        lines.append(f"[WARNING ] {warn}")
    return "\n".join(lines)


def _format_diff(diff: Dict[str, object]) -> str:
    a = diff["scan_a"]  # type: ignore[index]
    b = diff["scan_b"]  # type: ignore[index]
    delta = int(diff["score_delta"])  # type: ignore[arg-type]
    sign = "+" if delta > 0 else ""
    man = diff["manifest_diff"]  # type: ignore[index]
    counts = diff["counts"]  # type: ignore[index]
    lines = [
        f"SkillGuard Scan Diff: #{a['id']} ({a['target_name']}) -> #{b['id']} ({b['target_name']})",
        "-" * 60,
        f"Trust Score : {a['trust_score']} -> {b['trust_score']} ({sign}{delta})",
        f"Findings    : +{counts['added']} new | -{counts['removed']} fixed | {counts['persisting']} persisting",
        f"Groups      : +{diff['group_counts']['added']} new | -{diff['group_counts']['removed']} fixed",
        f"Integrity   : Package hash changed = {man['package_hash_changed']} "
        f"(+{len(man['files_added'])} added, -{len(man['files_removed'])} removed, {len(man['files_modified'])} modified)",
        "-" * 60,
    ]
    for label, key in (("NEW", "added"), ("FIXED", "removed")):
        bucket = diff.get(key, [])
        if bucket:
            lines.append(f"{label} findings:")
            for f in bucket:  # type: ignore[union-attr]
                lines.append(f"  [{str(f.get('severity', '')).upper()}] {f.get('rule_id', '')} {f.get('file', '')}:{f.get('line', 0)} — {f.get('title', '')}")
    return "\n".join(lines)


def _check_ci_thresholds(
    result: Dict[str, object],
    min_score: Optional[int],
    fail_on: Optional[str],
) -> int:
    score = int(result.get("trust_score", 0))
    if min_score is not None and score < int(min_score):
        _safe_print(
            f"Threshold failed: Trust Score {score} is below required minimum {min_score}.",
            file=sys.stderr,
        )
        return 1
    if fail_on and fail_on != "none":
        max_rank = SEVERITY_ORDER.get(fail_on.lower(), -1)
        for f in result.get("findings", []):
            if not isinstance(f, dict) or f.get("suppressed"):
                continue
            f_rank = SEVERITY_ORDER.get(str(f.get("severity", "info")).lower(), 99)
            if f_rank <= max_rank:
                _safe_print(
                    f"Policy failed: Active {str(f.get('severity', '')).upper()} finding ({f.get('rule_id', '')}) meets --fail-on {fail_on}.",
                    file=sys.stderr,
                )
                return 1
    return 0


def _open_browser_when_ready(url: str, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=1.0) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return
        except Exception:
            time.sleep(0.15)


def _run_server(port: int, open_browser: bool, db_path: Optional[str]) -> int:
    app = create_app(db_path=db_path, port=port, testing=False)
    url = f"http://{DEFAULT_HOST}:{port}"
    _safe_print(f"{__app_name__} v{__version__} listening on {url} (offline loopback mode)")
    if open_browser:
        threading.Thread(target=_open_browser_when_ready, args=(url,), daemon=True).start()
    app.run(host=DEFAULT_HOST, port=port, debug=False, use_reloader=False, threaded=True)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillguard",
        description="SkillGuard — 100% offline AI Skill, Plugin & MCP Server Security Auditor.",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--db", default=None, help="Override SQLite history database path.")

    sub = parser.add_subparsers(dest="command")

    # serve
    p_serve = sub.add_parser("serve", help="Start the local SkillGuard web UI (127.0.0.1:5068).")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port to bind (default {DEFAULT_PORT}).")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not automatically open a web browser.")

    # scan
    p_scan = sub.add_parser("scan", help="Statically audit a folder, .zip archive, raw text, demo, or GitHub repo.")
    p_scan.add_argument("target", nargs="?", default=None, help="Local folder, file, or .zip archive path.")
    p_scan.add_argument("--text", default=None, help="Scan raw pasted text directly.")
    p_scan.add_argument("--stdin", action="store_true", help="Read text to scan from stdin.")
    p_scan.add_argument("--filename", default="SKILL.md", help="Virtual filename for --text / --stdin.")
    p_scan.add_argument("--demo", choices=("safe", "review", "malicious"), default=None, help="Scan a fictional demo package.")
    p_scan.add_argument("--github", default=None, help="Opt-in SSRF-safe HTTPS fetch of GitHub owner/repo zipball.")
    p_scan.add_argument("--policy", choices=tuple(POLICY_PROFILES.keys()), default=DEFAULT_POLICY, help="Scoring policy profile.")
    p_scan.add_argument("--format", choices=("table", "json", "html", "csv", "md", "sarif"), default="table", help="Output format.")
    p_scan.add_argument("--out", default=None, help="Write formatted report to a file path.")
    p_scan.add_argument("--save", action="store_true", help="Save scan into local SQLite history.")
    p_scan.add_argument("--min-score", "--fail-under", dest="min_score", type=int, default=None, help="Exit 1 if Trust Score is below N.")
    p_scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default=None, help="Exit 1 if active finding >= severity exists.")

    # history
    p_hist = sub.add_parser("history", help="List saved scans from local SQLite history.")
    p_hist.add_argument("--limit", type=int, default=20, help="Maximum scans to display.")
    p_hist.add_argument("--format", choices=("table", "json"), default="table")

    # diff
    p_diff = sub.add_parser("diff", help="Compare two saved scans by ID.")
    p_diff.add_argument("scan_a", type=int, help="Baseline scan ID.")
    p_diff.add_argument("scan_b", type=int, help="Target/updated scan ID.")
    p_diff.add_argument("--format", choices=("table", "json"), default="table")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        return _run_server(DEFAULT_PORT, open_browser=True, db_path=args.db)

    if args.command == "serve":
        port = max(1, min(65535, int(args.port)))
        return _run_server(port, open_browser=not args.no_browser, db_path=args.db)

    store = SkillGuardStore(db_path=args.db)

    if args.command == "history":
        scans = store.list_scans(limit=args.limit)
        if args.format == "json":
            _safe_print(json.dumps(scans, indent=2, ensure_ascii=False))
        else:
            if not scans:
                _safe_print("No saved scans yet.")
            for s in scans:
                pin = " [PINNED]" if s.get("pinned_baseline") else ""
                _safe_print(
                    f"#{s['id']:<4} {s['trust_score']:>3}/100  [{s['verdict_label']:14s}]  "
                    f"{s['target_name']} ({s['source_type']}, {s['active_findings']} active){pin}"
                )
        return 0

    if args.command == "diff":
        diff = store.compare_scans(args.scan_a, args.scan_b)
        if diff is None:
            _safe_print("Error: one or both scan IDs were not found.", file=sys.stderr)
            return 2
        if args.format == "json":
            _safe_print(json.dumps(diff, indent=2, ensure_ascii=False))
        else:
            _safe_print(_format_diff(diff))
        return 0

    if args.command == "scan":
        disabled_rules, disabled_cats = store.get_disabled_sets()
        kwargs = {
            "policy_profile": args.policy,
            "disabled_rules": disabled_rules,
            "disabled_cats": disabled_cats,
            "custom_rules": store.list_custom_rules(),
            "suppression_map": store.get_suppression_map(),
        }
        try:
            if args.demo:
                result = scan_demo(args.demo, **kwargs)  # type: ignore[arg-type]
            elif args.github:
                result = scan_github_repo(args.github, **kwargs)  # type: ignore[arg-type]
            elif args.text is not None:
                result = scan_text(args.text, filename=args.filename, **kwargs)  # type: ignore[arg-type]
            elif args.stdin:
                result = scan_text(sys.stdin.read(), filename=args.filename, **kwargs)  # type: ignore[arg-type]
            elif args.target:
                result = scan_folder(args.target, **kwargs)  # type: ignore[arg-type]
            else:
                _safe_print("Error: provide a path, --text, --stdin, --demo, or --github.", file=sys.stderr)
                return 2
        except ScanError as exc:
            _safe_print(f"Scan error: {exc}", file=sys.stderr)
            return 2

        if args.save:
            result["id"] = store.save_scan(result)

        fmt = args.format
        if fmt == "json":
            output = export_json(result)
        elif fmt == "html":
            output = export_html(result)
        elif fmt == "csv":
            output = export_csv(result)
        elif fmt == "md":
            output = export_markdown(result)
        elif fmt == "sarif":
            output = export_sarif(result)
        else:
            output = _format_table(result)

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output, encoding="utf-8")
            _safe_print(f"Saved {fmt.upper()} report to {out_path}")
        else:
            _safe_print(output)

        return _check_ci_thresholds(result, args.min_score, args.fail_on)

    return 2
