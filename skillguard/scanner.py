"""Safe static scanner for folders, hardened ZIP archives, raw text, demos, and optional GitHub fetch."""

from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import stat
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import __version__
from .rules import (
    BIDI_CODEPOINTS,
    CATEGORY_META,
    DEFAULT_POLICY,
    DEMO_PACKAGES,
    DYNAMIC_RULES_CATALOG,
    PERMISSION_ORDER,
    POLICY_PROFILES,
    RULES,
    SEVERITY_ORDER,
    TROJAN_UNICODE_MAP,
    Rule,
    compute_trust_score,
    get_remediation_card,
    validate_safe_pattern,
)

MAX_ZIP_BYTES = 25 * 1024 * 1024       # 25 MB upload / archive cap
MAX_ZIP_ENTRIES = 1000                 # Max files inside a ZIP archive
MAX_ZIP_RATIO = 100.0                  # Reject zip bombs exceeding 100x ratio
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024  # 2 MB per text file
MAX_TOTAL_TEXT_BYTES = 20 * 1024 * 1024  # 20 MB aggregate text scanned
MAX_LINE_LENGTH = 4000                 # Bound regex input per line
MAX_FINDINGS = 400                     # Prevent UI/DB blowup on huge dumps
MAX_GITHUB_BYTES = 15 * 1024 * 1024    # 15 MB GitHub zipball cap
MAX_REDIRECTS = 5
GITHUB_TIMEOUT_SEC = 15

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo",
    ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".wav",
    ".avi", ".mov", ".sqlite", ".db",
})

MANIFEST_FILENAMES = frozenset({
    "mcp.json", ".mcp.json", "claude_desktop_config.json",
    "plugin.json", "package.json", "manifest.json",
})

SKIP_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".tox",
})

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,4096}={0,2}(?![A-Za-z0-9+/=])")
DECODED_SUSPICIOUS_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|previous\s+)?instructions|system\s+prompt|exfiltrat|"
    r"curl\s+|wget\s+|powershell|invoke-expression|bash\s+-c|/bin/sh|"
    r"os\.system|subprocess|eval\(|exec\(|id_rsa|\.ssh|\.aws|api_key|webhook)",
    re.IGNORECASE,
)

GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
ALLOWED_GITHUB_HOSTS = frozenset({
    "api.github.com", "github.com", "codeload.github.com",
})

SECRET_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(gh[pousr]_[A-Za-z0-9]{10})[A-Za-z0-9]{12,}"), r"\1...[REDACTED]"),
    (re.compile(r"(sk-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]{12,}"), r"\1...[REDACTED]"),
    (re.compile(r"(AKIA[0-9A-Z]{6})[0-9A-Z]{10}"), r"\1...[REDACTED]"),
    (re.compile(r"(webhooks/\d{6,}/)[A-Za-z0-9_-]{10,}"), r"\1[REDACTED]"),
    (re.compile(r"(api\.telegram\.org/bot\d+:)[A-Za-z0-9_-]{10,}"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)((?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"])([^'\"\s]{8,})(['\"])"),
        r"\1[REDACTED]\3",
    ),
)

_DYNAMIC_MAP: Dict[str, Dict[str, str]] = {d["rule_id"]: d for d in DYNAMIC_RULES_CATALOG}


class ScanError(ValueError):
    """Raised when an input fails safety validation or cannot be scanned safely."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_rel_path(raw: str) -> str:
    posix = raw.replace("\\", "/").lstrip("./")
    parts = [p for p in posix.split("/") if p not in ("", ".")]
    return "/".join(parts) or "snippet.txt"


def _escape_invisible_unicode(text: str) -> str:
    """Replace invisible/bidi control codepoints with readable [U+XXXX] tags for safe UI rendering."""
    out: List[str] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in TROJAN_UNICODE_MAP and not (cp == 0xFEFF and idx == 0):
            out.append(f"[U+{cp:04X}]")
        elif cp < 0x20 and ch not in ("\t", "\n", "\r"):
            out.append(f"[CTRL+0x{cp:02X}]")
        else:
            out.append(ch)
    return "".join(out)


def redact_snippet(text: str, force_secret_redact: bool = False) -> str:
    """Redact potential secret values and visualize invisible Unicode characters."""
    cleaned = _escape_invisible_unicode(text)
    if force_secret_redact or any(k in cleaned.lower() for k in ("key", "token", "secret", "password", "webhook", "bot", "akia", "sk-", "ghp_")):
        for pat, repl in SECRET_REDACT_PATTERNS:
            cleaned = pat.sub(repl, cleaned)
    if len(cleaned) > 280:
        cleaned = cleaned[:277] + "..."
    return cleaned


def _compute_fingerprint(rule_id: str, rel_path: str, stable_evidence: str) -> str:
    """Stable SHA-256 fingerprint independent of line number so edits automatically re-alert."""
    normalized = " ".join(stable_evidence.strip().split())[:240]
    payload = f"{rule_id}|{rel_path}|{normalized}"
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def _build_context(lines: Sequence[str], line_no: int, radius: int = 3) -> List[Dict[str, object]]:
    """Build ±3 line safely redacted context around 1-based line_no."""
    if not lines:
        return []
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    ctx: List[Dict[str, object]] = []
    for num in range(start, end + 1):
        raw_line = lines[num - 1]
        if len(raw_line) > 360:
            raw_line = raw_line[:357] + "..."
        ctx.append(
            {
                "line_no": num,
                "text": redact_snippet(raw_line, force_secret_redact=True),
                "is_match": num == line_no,
            }
        )
    return ctx


def _is_binary_bytes(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:8192]:
        return True
    sample = data[:4096]
    ctrl = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return (ctrl / len(sample)) > 0.25


def _make_finding(
    *,
    rule_id: str,
    title: str,
    category: str,
    severity: str,
    permission: str,
    rel_path: str,
    line_no: int,
    snippet: str,
    stable_evidence: str,
    explanation: str,
    remediation: str,
    lines: Sequence[str],
    source: str = "builtin",
    force_redact: bool = False,
) -> Dict[str, object]:
    card = get_remediation_card(rule_id, explanation, remediation)
    return {
        "rule_id": rule_id,
        "title": title,
        "category": category,
        "category_label": str(CATEGORY_META.get(category, {}).get("label", category)),
        "severity": severity,
        "permission": permission,
        "file": rel_path,
        "line": int(line_no),
        "snippet": redact_snippet(snippet, force_secret_redact=force_redact),
        "explanation": explanation,
        "remediation": remediation,
        "why_it_matters": card["why"],
        "what_to_check": card["check"],
        "safer_alternative": card["alternative"],
        "fingerprint": _compute_fingerprint(rule_id, rel_path, stable_evidence),
        "context": _build_context(lines, line_no, radius=3),
        "suppressed": False,
        "source": source,
    }


def _line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _scan_unicode_trojans(
    rel_path: str,
    text: str,
    lines: Sequence[str],
    disabled_rules: Set[str],
    disabled_cats: Set[str],
    findings: List[Dict[str, object]],
) -> None:
    if "unicode_tricks" in disabled_cats:
        return
    bidi_seen = 0
    zw_seen = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp not in TROJAN_UNICODE_MAP:
            continue
        if cp == 0xFEFF and idx == 0:
            continue
        is_bidi = cp in BIDI_CODEPOINTS
        rule_id = "SG-UNI-001" if is_bidi else "SG-UNI-002"
        if rule_id in disabled_rules:
            continue
        if is_bidi:
            if bidi_seen >= 3:
                continue
            bidi_seen += 1
        else:
            if zw_seen >= 3:
                continue
            zw_seen += 1
        line_no = _line_number_for_offset(text, idx)
        raw_line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        meta = _DYNAMIC_MAP[rule_id]
        label = TROJAN_UNICODE_MAP[cp]
        findings.append(
            _make_finding(
                rule_id=rule_id,
                title=f"{meta['title']} ({label})",
                category="unicode_tricks",
                severity=meta["severity"],
                permission=meta["permission"],
                rel_path=rel_path,
                line_no=line_no,
                snippet=raw_line,
                stable_evidence=f"{label}:{raw_line}",
                explanation=meta["explanation"],
                remediation=meta["remediation"],
                lines=lines,
            )
        )


def _scan_base64_payloads(
    rel_path: str,
    text: str,
    lines: Sequence[str],
    disabled_rules: Set[str],
    disabled_cats: Set[str],
    findings: List[Dict[str, object]],
) -> None:
    if "prompt_injection" in disabled_cats or "SG-PI-007" in disabled_rules:
        return
    hits = 0
    for match in BASE64_CANDIDATE_RE.finditer(text):
        if hits >= 3:
            break
        token = match.group(0)
        # Skip common hex/sha strings or unpadded tokens that don't resemble base64 length
        if len(token) % 4 != 0:
            continue
        try:
            decoded_bytes = base64.b64decode(token, validate=True)
        except Exception:
            continue
        if len(decoded_bytes) < 12 or len(decoded_bytes) > 4096:
            continue
        try:
            decoded = decoded_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t") / max(1, len(decoded))
        if printable_ratio < 0.85:
            continue
        if not DECODED_SUSPICIOUS_RE.search(decoded):
            continue
        line_no = _line_number_for_offset(text, match.start())
        meta = _DYNAMIC_MAP["SG-PI-007"]
        preview = " ".join(decoded.strip().split())[:140]
        findings.append(
            _make_finding(
                rule_id="SG-PI-007",
                title=meta["title"],
                category="prompt_injection",
                severity=meta["severity"],
                permission=meta["permission"],
                rel_path=rel_path,
                line_no=line_no,
                snippet=f"Decoded preview: {preview}",
                stable_evidence=token[:80],
                explanation=meta["explanation"],
                remediation=meta["remediation"],
                lines=lines,
                force_redact=True,
            )
        )
        hits += 1


def _is_unpinned_package_arg(cmd: str, args: Sequence[str]) -> Optional[str]:
    low_cmd = os.path.basename(cmd).lower()
    joined = [str(a) for a in args]
    if low_cmd in ("npx", "npx.cmd"):
        for arg in joined:
            if arg.startswith("-"):
                continue
            # Check scoped (@org/pkg@1.2.3) vs unscoped (pkg@1.2.3)
            if arg.startswith("@"):
                if arg.count("@") < 2:
                    return f"npx {arg}"
            elif "@" not in arg:
                return f"npx {arg}"
            break
    elif low_cmd in ("uvx", "uvx.exe"):
        for arg in joined:
            if arg.startswith("-"):
                continue
            if "==" not in arg and "@" not in arg:
                return f"uvx {arg}"
            break
    elif low_cmd in ("pip", "pip3", "pip.exe") and "install" in joined:
        idx = joined.index("install")
        for arg in joined[idx + 1 :]:
            if arg.startswith("-"):
                continue
            if "==" not in arg:
                return f"pip install {arg}"
            break
    return None


def _is_secret_env_name(name: str) -> bool:
    upper = name.upper()
    if upper in ("*", "ALL"):
        return True
    return any(tok in upper for tok in ("TOKEN", "SECRET", "API_KEY", "PASSWORD", "PRIVATE_KEY", "CREDENTIAL", "AUTH_KEY"))


def _is_broad_fs_perm(val: str) -> bool:
    v = val.strip()
    return v in ("/", "/*", "~", "~/", "$HOME", "*", "**", "C:\\", "C:/", "C:\\*")


def _is_broad_net_perm(val: str) -> bool:
    v = val.strip().lower()
    if v in ("*", "*.*", "0.0.0.0", "all"):
        return True
    if v.startswith("http://") and not (
        v.startswith("http://127.0.0.1") or v.startswith("http://localhost") or v.startswith("http://[::1]")
    ):
        return True
    return False


def _audit_manifest_json(
    rel_path: str,
    text: str,
    lines: Sequence[str],
    disabled_rules: Set[str],
    disabled_cats: Set[str],
    findings: List[Dict[str, object]],
) -> None:
    base = os.path.basename(rel_path).lower()
    if base not in MANIFEST_FILENAMES:
        return

    def invalid_manifest(reason: str, line: int = 1) -> None:
        # Scan integrity is not a configurable detection rule. Do not expose
        # unredacted parser evidence in this diagnostic.
        findings.append(_make_finding(
            rule_id="SG-GEN-003", title="Manifest could not be fully audited",
            category="integrity", severity="high", permission="",
            rel_path=rel_path, line_no=line, snippet=reason,
            stable_evidence=reason, explanation=reason,
            remediation="Supply complete, valid manifest JSON and scan again.",
            lines=(),
        ))

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        invalid_manifest(f"Invalid JSON at line {exc.lineno}, column {exc.colno}.", exc.lineno)
        return
    except (ValueError, TypeError, RecursionError):
        invalid_manifest("Invalid manifest JSON.")
        return
    if not isinstance(data, dict):
        invalid_manifest("Manifest must be a JSON object.")
        return
    if base in {"mcp.json", ".mcp.json", "claude_desktop_config.json"}:
        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            invalid_manifest("Expected mcpServers object.")
            return
        if any(not isinstance(server, dict) or not (
            isinstance(server.get("command"), str) and server["command"].strip()
            or isinstance(server.get("url"), str) and server["url"].strip()
        ) for server in servers.values()):
            invalid_manifest("Each MCP server must specify a command or URL.")
    if base == "package.json" and "scripts" in data and (
        not isinstance(data["scripts"], dict)
        or any(not isinstance(script, str) for script in data["scripts"].values())
    ):
        invalid_manifest("Expected scripts object with string commands.")
    if "manifest" in disabled_cats:
        return

    def _find_line(needle: str) -> int:
        for idx, ln in enumerate(lines, start=1):
            if needle in ln:
                return idx
        return 1

    # 1. package.json lifecycle scripts
    scripts = data.get("scripts")
    if isinstance(scripts, dict) and "SG-MAN-001" not in disabled_rules:
        meta = _DYNAMIC_MAP["SG-MAN-001"]
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            val = scripts.get(hook)
            if isinstance(val, str) and val.strip():
                findings.append(
                    _make_finding(
                        rule_id="SG-MAN-001",
                        title=f"{meta['title']} ({hook})",
                        category="manifest",
                        severity=meta["severity"],
                        permission=meta["permission"],
                        rel_path=rel_path,
                        line_no=_find_line(f'"{hook}"'),
                        snippet=f'"{hook}": "{val[:180]}"',
                        stable_evidence=f"{hook}:{val}",
                        explanation=meta["explanation"],
                        remediation=meta["remediation"],
                        lines=lines,
                    )
                )

    # 2. mcpServers audit (mcp.json / claude_desktop_config.json)
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for srv_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", "")).strip()
            args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
            args_str = " ".join(str(a) for a in args)
            low_cmd = os.path.basename(cmd).lower()

            shell_cmds = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "curl", "wget"}
            inline_exec = (
                low_cmd in ("node", "node.exe") and "-e" in args
            ) or (
                low_cmd in ("python", "python3", "python.exe") and "-c" in args
            )
            if (low_cmd in shell_cmds or inline_exec) and "SG-MAN-002" not in disabled_rules:
                meta = _DYNAMIC_MAP["SG-MAN-002"]
                findings.append(
                    _make_finding(
                        rule_id="SG-MAN-002",
                        title=f"{meta['title']} ({srv_name})",
                        category="manifest",
                        severity=meta["severity"],
                        permission=meta["permission"],
                        rel_path=rel_path,
                        line_no=_find_line(cmd or srv_name),
                        snippet=f"{srv_name}: {cmd} {args_str}".strip(),
                        stable_evidence=f"{srv_name}:{cmd}:{args_str}",
                        explanation=meta["explanation"],
                        remediation=meta["remediation"],
                        lines=lines,
                    )
                )

            unpinned = _is_unpinned_package_arg(cmd, args)
            if not unpinned:
                # Also detect unpinned npx/pip/uvx tucked inside shell args
                m = re.search(r"\b(npx(?:\s+-y)?\s+@?[a-zA-Z0-9._/-]+)", args_str)
                if m and m.group(1).split()[-1].count("@") < (2 if m.group(1).split()[-1].startswith("@") else 1):
                    unpinned = m.group(1)
            if unpinned and "SG-MAN-003" not in disabled_rules:
                meta = _DYNAMIC_MAP["SG-MAN-003"]
                findings.append(
                    _make_finding(
                        rule_id="SG-MAN-003",
                        title=f"{meta['title']} ({srv_name})",
                        category="manifest",
                        severity=meta["severity"],
                        permission=meta["permission"],
                        rel_path=rel_path,
                        line_no=_find_line(srv_name),
                        snippet=f"{srv_name}: {unpinned}",
                        stable_evidence=f"unpinned:{srv_name}:{unpinned}",
                        explanation=meta["explanation"],
                        remediation=meta["remediation"],
                        lines=lines,
                    )
                )

            env_map = cfg.get("env")
            if isinstance(env_map, dict) and "SG-MAN-004" not in disabled_rules:
                meta = _DYNAMIC_MAP["SG-MAN-004"]
                for env_name in env_map.keys():
                    if _is_secret_env_name(str(env_name)):
                        findings.append(
                            _make_finding(
                                rule_id="SG-MAN-004",
                                title=f"{meta['title']} ({env_name})",
                                category="manifest",
                                severity=meta["severity"],
                                permission=meta["permission"],
                                rel_path=rel_path,
                                line_no=_find_line(str(env_name)),
                                snippet=f"{srv_name} requests env key: {env_name}",
                                stable_evidence=f"env:{srv_name}:{env_name}",
                                explanation=meta["explanation"],
                                remediation=meta["remediation"],
                                lines=lines,
                                force_redact=True,
                            )
                        )

    # 3. Permissions / endpoints audit (plugin.json / mcp.json)
    if "SG-MAN-005" not in disabled_rules:
        meta = _DYNAMIC_MAP["SG-MAN-005"]
        perms = data.get("permissions")
        if isinstance(perms, dict):
            net_list = perms.get("network", [])
            if isinstance(net_list, list):
                for entry in net_list:
                    if isinstance(entry, str) and _is_broad_net_perm(entry):
                        findings.append(
                            _make_finding(
                                rule_id="SG-MAN-005",
                                title="Wildcard or plaintext network permission",
                                category="manifest",
                                severity=meta["severity"],
                                permission="Network",
                                rel_path=rel_path,
                                line_no=_find_line(entry),
                                snippet=f'permissions.network includes "{entry}"',
                                stable_evidence=f"perm-net:{entry}",
                                explanation=meta["explanation"],
                                remediation=meta["remediation"],
                                lines=lines,
                            )
                        )
            fs_list = perms.get("filesystem", [])
            if isinstance(fs_list, list):
                for entry in fs_list:
                    if isinstance(entry, str) and _is_broad_fs_perm(entry):
                        findings.append(
                            _make_finding(
                                rule_id="SG-MAN-005",
                                title="Unrestricted root or home filesystem permission",
                                category="manifest",
                                severity=meta["severity"],
                                permission="File Write",
                                rel_path=rel_path,
                                line_no=_find_line(entry),
                                snippet=f'permissions.filesystem includes "{entry}"',
                                stable_evidence=f"perm-fs:{entry}",
                                explanation=meta["explanation"],
                                remediation=meta["remediation"],
                                lines=lines,
                            )
                        )
        endpoints = data.get("endpoints")
        if isinstance(endpoints, list):
            for entry in endpoints:
                if isinstance(entry, str) and _is_broad_net_perm(entry):
                    findings.append(
                        _make_finding(
                            rule_id="SG-MAN-005",
                            title="Wildcard or plaintext HTTP endpoint",
                            category="manifest",
                            severity=meta["severity"],
                            permission="Network",
                            rel_path=rel_path,
                            line_no=_find_line(entry),
                            snippet=f'endpoints includes "{entry}"',
                            stable_evidence=f"endpoint:{entry}",
                            explanation=meta["explanation"],
                            remediation=meta["remediation"],
                            lines=lines,
                        )
                    )


def _scan_text_content(
    rel_path: str,
    text: str,
    *,
    disabled_rules: Set[str],
    disabled_cats: Set[str],
    compiled_custom_rules: Sequence[Tuple[Dict[str, object], re.Pattern[str]]],
    findings: List[Dict[str, object]],
) -> None:
    ext = os.path.splitext(rel_path)[1].lower()
    lines = text.splitlines()

    # Built-in regex rules
    is_manifest_file = os.path.basename(rel_path).lower() in MANIFEST_FILENAMES
    for rule in RULES:
        if len(findings) >= MAX_FINDINGS:
            return
        if rule.rule_id in disabled_rules or rule.category in disabled_cats:
            continue
        if rule.file_types and ext not in rule.file_types:
            continue
        # Avoid double-counting structured manifest checks already emitted by _audit_manifest_json.
        if is_manifest_file and rule.rule_id in ("SG-SEC-002", "SG-SH-008"):
            continue
        matches_in_file = 0
        # Multi-line HTML comment rules search full bounded text; others scan line-by-line for ReDoS safety
        if rule.rule_id in ("SG-PI-004", "SG-PI-005"):
            for match in rule.pattern.finditer(text):
                if matches_in_file >= rule.max_per_file or len(findings) >= MAX_FINDINGS:
                    break
                line_no = _line_number_for_offset(text, match.start())
                snippet = " ".join(match.group(0).strip().split())
                findings.append(
                    _make_finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        permission=rule.permission,
                        rel_path=rel_path,
                        line_no=line_no,
                        snippet=snippet,
                        stable_evidence=snippet,
                        explanation=rule.explanation,
                        remediation=rule.remediation,
                        lines=lines,
                        force_redact=rule.redact_secrets,
                    )
                )
                matches_in_file += 1
        else:
            for line_no, raw_line in enumerate(lines, start=1):
                if matches_in_file >= rule.max_per_file or len(findings) >= MAX_FINDINGS:
                    break
                bounded = raw_line[:MAX_LINE_LENGTH]
                match = rule.pattern.search(bounded)
                if not match:
                    continue
                findings.append(
                    _make_finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        permission=rule.permission,
                        rel_path=rel_path,
                        line_no=line_no,
                        snippet=raw_line.strip() or match.group(0),
                        stable_evidence=raw_line.strip() or match.group(0),
                        explanation=rule.explanation,
                        remediation=rule.remediation,
                        lines=lines,
                        force_redact=rule.redact_secrets,
                    )
                )
                matches_in_file += 1

    # Custom user rules
    for meta, pat in compiled_custom_rules:
        if len(findings) >= MAX_FINDINGS:
            return
        cat = str(meta.get("category", "prompt_injection"))
        rid = str(meta.get("rule_id", "CUSTOM-001"))
        if not meta.get("enabled", True) or rid in disabled_rules or cat in disabled_cats:
            continue
        matches_in_file = 0
        for line_no, raw_line in enumerate(lines, start=1):
            if matches_in_file >= 3 or len(findings) >= MAX_FINDINGS:
                break
            bounded = raw_line[:MAX_LINE_LENGTH]
            if not pat.search(bounded):
                continue
            findings.append(
                _make_finding(
                    rule_id=rid,
                    title=str(meta.get("title", "Custom rule match")),
                    category=cat,
                    severity=str(meta.get("severity", "medium")).lower(),
                    permission=str(meta.get("permission", "Prompt Injection")),
                    rel_path=rel_path,
                    line_no=line_no,
                    snippet=raw_line.strip(),
                    stable_evidence=raw_line.strip(),
                    explanation=str(meta.get("explanation", "")),
                    remediation=str(meta.get("remediation", "")),
                    lines=lines,
                    source="custom",
                )
            )
            matches_in_file += 1

    if len(findings) < MAX_FINDINGS:
        _scan_unicode_trojans(rel_path, text, lines, disabled_rules, disabled_cats, findings)
    if len(findings) < MAX_FINDINGS:
        _scan_base64_payloads(rel_path, text, lines, disabled_rules, disabled_cats, findings)
    if len(findings) < MAX_FINDINGS:
        _audit_manifest_json(rel_path, text, lines, disabled_rules, disabled_cats, findings)


def _compile_custom_rules(custom_rules: Optional[Sequence[Dict[str, object]]]) -> List[Tuple[Dict[str, object], re.Pattern[str]]]:
    compiled: List[Tuple[Dict[str, object], re.Pattern[str]]] = []
    if not custom_rules:
        return compiled
    for cr in custom_rules:
        if not cr.get("enabled", True):
            continue
        try:
            pat = validate_safe_pattern(
                str(cr.get("pattern", "")),
                match_type=str(cr.get("match_type", "literal")),
                case_sensitive=bool(cr.get("case_sensitive", False)),
            )
            compiled.append((cr, pat))
        except ValueError:
            continue
    return compiled


def _finalize_result(
    *,
    source_type: str,
    target_name: str,
    policy_profile: str,
    findings: List[Dict[str, object]],
    file_manifest: List[Dict[str, object]],
    warnings: List[str],
    text_files_scanned: int,
    binary_files_skipped: int,
    non_ws_chars: int,
    total_bytes_read: int,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    pol_key = policy_profile if policy_profile in POLICY_PROFILES else DEFAULT_POLICY
    empty_warning = False

    if text_files_scanned == 0 or non_ws_chars == 0:
        empty_warning = True
        if binary_files_skipped > 0 and text_files_scanned == 0:
            meta = _DYNAMIC_MAP["SG-GEN-002"]
            rid = "SG-GEN-002"
            msg = "Only binary/unreadable files were found; static auditing cannot verify safety."
        else:
            meta = _DYNAMIC_MAP["SG-GEN-001"]
            rid = "SG-GEN-001"
            msg = "No scannable text content found; empty input cannot be verified safe."
        warnings.append(msg)
        findings.append(
            _make_finding(
                rule_id=rid,
                title=meta["title"],
                category="integrity",
                severity=meta["severity"],
                permission=meta["permission"],
                rel_path=target_name,
                line_no=0,
                snippet=msg,
                stable_evidence=f"empty:{rid}",
                explanation=meta["explanation"],
                remediation=meta["remediation"],
                lines=(),
            )
        )

    # Deduplicate exact (rule_id, file, line, snippet) hits while preserving deterministic order
    seen_keys: Set[Tuple[str, str, int, str]] = set()
    deduped: List[Dict[str, object]] = []
    for f in findings:
        dk = (str(f["rule_id"]), str(f["file"]), int(f["line"]), str(f["snippet"]))
        if dk in seen_keys:
            continue
        seen_keys.add(dk)
        deduped.append(f)

    # Apply fingerprint suppressions
    sup_map = suppression_map or {}
    suppressed_count = 0
    sev_all = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    sev_active = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    permissions: Dict[str, int] = {p: 0 for p in PERMISSION_ORDER}

    for f in deduped:
        sev = str(f.get("severity", "info")).lower()
        sev_all[sev] = sev_all.get(sev, 0) + 1
        fp = str(f.get("fingerprint", "")).lower()
        sup = sup_map.get(fp)
        if sup:
            f["suppressed"] = True
            f["suppression_id"] = sup["id"]
            f["suppression_reason"] = sup["reason"]
            f["suppression_created_at"] = sup["created_at"]
            suppressed_count += 1
        else:
            f["suppressed"] = False
            sev_active[sev] = sev_active.get(sev, 0) + 1
            perm = str(f.get("permission", ""))
            if perm:
                permissions[perm] = permissions.get(perm, 0) + 1

    deduped.sort(
        key=lambda x: (
            1 if x.get("suppressed") else 0,
            SEVERITY_ORDER.get(str(x.get("severity", "info")), 9),
            str(x.get("file", "")),
            int(x.get("line", 0)),
            str(x.get("rule_id", "")),
        )
    )

    score, verdict, verdict_label, deductions = compute_trust_score(deduped, policy=pol_key)
    # Empty/binary-only guard: never label an empty or binary-only scan Safe to Install
    if empty_warning and score >= 80:
        score = 72
        verdict = "review"
        verdict_label = "Review First"

    if binary_files_skipped:
        warnings.append(f"{binary_files_skipped} binary/unreadable file(s) skipped; review those separately.")
    warnings.append("Static analysis cannot guarantee safety; inspect provenance and findings before installing.")

    sorted_manifest = sorted(file_manifest, key=lambda m: str(m.get("path", "")))
    pkg_hasher = hashlib.sha256()
    for m in sorted_manifest:
        pkg_hasher.update(
            f"{m.get('path', '')}:{m.get('sha256', '')}:{m.get('size_bytes', 0)}\n".encode("utf-8", errors="replace")
        )
    package_sha256 = pkg_hasher.hexdigest()

    return {
        "schema_version": __version__,
        "scanned_at": _utc_now(),
        "source_type": source_type,
        "target_name": target_name,
        "policy_profile": pol_key,
        "policy_label": str(POLICY_PROFILES[pol_key]["label"]),
        "trust_score": score,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "total_findings": len(deduped),
        "active_findings": len(deduped) - suppressed_count,
        "suppressed_findings": suppressed_count,
        "severity_counts": sev_all,
        "active_severity_counts": sev_active,
        "category_deductions": deductions,
        "permissions": permissions,
        "files_scanned": len(sorted_manifest),
        "text_files_scanned": text_files_scanned,
        "binary_files_skipped": binary_files_skipped,
        "bytes_scanned": total_bytes_read,
        "empty_warning": empty_warning,
        "warnings": warnings,
        "package_sha256": package_sha256,
        "file_manifest": sorted_manifest,
        "findings": deduped,
    }


def _scan_entries(
    entries: Iterable[Tuple[str, bytes]],
    *,
    source_type: str,
    target_name: str,
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
    initial_warnings: Optional[List[str]] = None,
) -> Dict[str, object]:
    d_rules = set(disabled_rules or ())
    d_cats = set(disabled_cats or ())
    compiled_custom = _compile_custom_rules(custom_rules)
    findings: List[Dict[str, object]] = []
    manifest: List[Dict[str, object]] = []
    warnings: List[str] = list(initial_warnings or ())

    text_files = 0
    binary_files = 0
    non_ws_chars = 0
    total_text_bytes = 0
    long_line_files = 0

    for raw_name, raw_bytes in entries:
        rel_path = _normalize_rel_path(raw_name)
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        size = len(raw_bytes)
        ext = os.path.splitext(rel_path)[1].lower()

        if size > MAX_SINGLE_FILE_BYTES:
            warnings.append(f"Skipped oversized file (>2 MB): {rel_path}")
            manifest.append({"path": rel_path, "size_bytes": size, "sha256": sha256, "kind": "skipped"})
            continue

        if ext in BINARY_EXTENSIONS or _is_binary_bytes(raw_bytes):
            binary_files += 1
            manifest.append({"path": rel_path, "size_bytes": size, "sha256": sha256, "kind": "binary"})
            continue

        if total_text_bytes + size > MAX_TOTAL_TEXT_BYTES:
            warnings.append("Reached 20 MB aggregate text scan limit; remaining files skipped.")
            manifest.append({"path": rel_path, "size_bytes": size, "sha256": sha256, "kind": "skipped"})
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        if any(len(line) > MAX_LINE_LENGTH for line in text.splitlines()):
            long_line_files += 1
        total_text_bytes += size
        text_files += 1
        non_ws_chars += sum(1 for ch in text if not ch.isspace())
        manifest.append({"path": rel_path, "size_bytes": size, "sha256": sha256, "kind": "text"})

        _scan_text_content(
            rel_path,
            text,
            disabled_rules=d_rules,
            disabled_cats=d_cats,
            compiled_custom_rules=compiled_custom,
            findings=findings,
        )

    if d_rules or d_cats:
        warnings.append(f"Reduced rule coverage: {len(d_rules)} rule(s), {len(d_cats)} category/categories disabled.")
    if long_line_files:
        warnings.append(f"{long_line_files} file(s) contain lines beyond the regex scan length limit.")
    if len(findings) >= MAX_FINDINGS:
        warnings.append("Reached the finding limit; not all findings could be reported.")
    if text_files and (warnings or binary_files):
        reason = "Some files, content or rules were outside this scan's coverage. Review the coverage warnings."
        findings.append(_make_finding(rule_id="SG-GEN-004", title="Limited scan coverage",
            category="integrity", severity="medium", permission="", rel_path=target_name,
            line_no=0, snippet=reason, stable_evidence="limited-coverage",
            explanation=reason, remediation="Review skipped files separately and re-scan with relevant rules enabled.", lines=()))
    result = _finalize_result(
        source_type=source_type,
        target_name=target_name,
        policy_profile=policy_profile,
        findings=findings,
        file_manifest=manifest,
        warnings=warnings,
        text_files_scanned=text_files,
        binary_files_skipped=binary_files,
        non_ws_chars=non_ws_chars,
        total_bytes_read=total_text_bytes,
        suppression_map=suppression_map,
    )
    result["disabled_rule_count"] = len(d_rules)
    result["disabled_category_count"] = len(d_cats)
    result["coverage_limited"] = any(f.get("rule_id") in ("SG-GEN-001","SG-GEN-002","SG-GEN-003","SG-GEN-004") for f in result["findings"])
    return result


def scan_text(
    text: str,
    filename: str = "SKILL.md",
    *,
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Safely scan pasted raw text without writing or executing anything."""
    safe_name = _normalize_rel_path(os.path.basename(filename or "SKILL.md"))
    raw = (text or "").encode("utf-8", errors="replace")
    if len(raw) > MAX_SINGLE_FILE_BYTES:
        raise ScanError("Pasted text exceeds the 2 MB single-input limit.")
    return _scan_entries(
        [(safe_name, raw)],
        source_type="text",
        target_name=safe_name,
        policy_profile=policy_profile,
        disabled_rules=disabled_rules,
        disabled_cats=disabled_cats,
        custom_rules=custom_rules,
        suppression_map=suppression_map,
    )


def scan_demo(
    demo_id: str,
    *,
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Scan one of the built-in fictional demo packages ('safe', 'review', 'malicious')."""
    pkg = DEMO_PACKAGES.get(str(demo_id or "").lower())
    if not pkg:
        raise ScanError(f"Unknown demo package '{demo_id}'. Choose: safe, review, malicious.")
    files = pkg["files"]
    entries = [(path, str(body).encode("utf-8")) for path, body in files.items()]  # type: ignore[union-attr]
    return _scan_entries(
        entries,
        source_type="demo",
        target_name=str(pkg["name"]),
        policy_profile=policy_profile,
        disabled_rules=disabled_rules,
        disabled_cats=disabled_cats,
        custom_rules=custom_rules,
        suppression_map=suppression_map,
    )


def _validate_zip_member_name(name: str) -> str:
    if "\x00" in name:
        raise ScanError("ZIP archive rejected: null byte in entry path.")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise ScanError(f"ZIP archive rejected (Zip Slip absolute path): {name}")
    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        raise ScanError(f"ZIP archive rejected (Zip Slip path traversal): {name}")
    return normalized


def scan_zip_bytes(
    data: bytes,
    archive_name: str = "upload.zip",
    *,
    source_type: str = "zip",
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Hardened in-memory ZIP archive scanner rejecting Zip Slip, symlinks, zip bombs, and oversized inputs."""
    if not data:
        raise ScanError("Uploaded ZIP archive is empty.")
    if len(data) > MAX_ZIP_BYTES:
        raise ScanError(f"ZIP archive exceeds the {MAX_ZIP_BYTES // (1024 * 1024)} MB safety cap.")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ScanError(f"Invalid or corrupted ZIP archive: {exc}") from exc

    entries: List[Tuple[str, bytes]] = []
    warnings: List[str] = []
    total_compressed = 0
    total_uncompressed = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ScanError(f"ZIP archive rejected: exceeds {MAX_ZIP_ENTRIES} entry cap ({len(infos)} entries).")

        seen_names = set()
        for info in infos:
            member_name = _validate_zip_member_name(info.filename)
            logical_name = _normalize_rel_path(member_name)
            if logical_name in seen_names:
                raise ScanError(f"ZIP archive rejected: duplicate logical entry path ({logical_name}).")
            seen_names.add(logical_name)
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                raise ScanError(f"ZIP archive rejected: symbolic link entry detected ({member_name}).")
            if info.is_dir():
                continue

            comp_size = max(0, int(info.compress_size))
            file_size = max(0, int(info.file_size))
            if comp_size > 0 and (file_size / comp_size) > MAX_ZIP_RATIO:
                raise ScanError(
                    f"ZIP archive rejected (potential zip bomb >{int(MAX_ZIP_RATIO)}x ratio): {member_name}"
                )
            if comp_size == 0 and file_size > 65536:
                raise ScanError(f"ZIP archive rejected (suspicious compressed ratio): {member_name}")

            total_compressed += comp_size
            total_uncompressed += file_size
            if total_uncompressed > MAX_TOTAL_TEXT_BYTES * 2:
                raise ScanError("ZIP archive rejected: total expanded size exceeds safety limit (40 MB).")
            if total_compressed > 0 and (total_uncompressed / total_compressed) > MAX_ZIP_RATIO:
                raise ScanError(f"ZIP archive rejected (aggregate zip bomb >{int(MAX_ZIP_RATIO)}x ratio).")

            # Read capped bytes directly so forged ZIP headers cannot exhaust RAM
            read_limit = MAX_SINGLE_FILE_BYTES + 1
            try:
                with zf.open(info, "r") as stream:
                    blob = stream.read(read_limit)
            except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                warnings.append(f"Skipped unreadable ZIP member ({exc}): {member_name}")
                continue
            if len(blob) > MAX_SINGLE_FILE_BYTES:
                warnings.append(f"Skipped oversized ZIP member (>2 MB): {member_name}")
                continue
            if comp_size > 0 and (len(blob) / comp_size) > MAX_ZIP_RATIO:
                raise ScanError(f"ZIP archive rejected (actual decompression ratio >{int(MAX_ZIP_RATIO)}x): {member_name}")
            entries.append((member_name, blob))

    safe_target = os.path.basename(archive_name or "upload.zip")
    return _scan_entries(
        entries,
        source_type=source_type,
        target_name=safe_target,
        policy_profile=policy_profile,
        disabled_rules=disabled_rules,
        disabled_cats=disabled_cats,
        custom_rules=custom_rules,
        suppression_map=suppression_map,
        initial_warnings=warnings,
    )


def _is_windows_device_name(path_str: str) -> bool:
    for part in path_str.replace("/", "\\").split("\\"):
        stem = part.split(".")[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            return True
    return False


def _read_regular_capped(path: str, limit: int) -> bytes:
    """Reject non-regular files and cap actual reads even if a file grows after stat."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("Not a regular file")
        blob = stream.read(limit + 1)
    if len(blob) > limit:
        raise OSError("File exceeds scan size limit")
    return blob


def scan_folder(
    folder_path: str | Path,
    *,
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Safely scan a local folder or .zip file path using os.path.realpath()."""
    raw_input = str(folder_path or "").strip()
    if not raw_input:
        raise ScanError("Please provide a valid local folder or .zip path.")
    if "\x00" in raw_input:
        raise ScanError("Invalid path: null byte detected.")
    if raw_input.startswith("\\\\.\\") or _is_windows_device_name(raw_input):
        raise ScanError("Invalid path: device paths are not permitted.")

    resolved = os.path.realpath(raw_input)
    if not os.path.exists(resolved):
        raise ScanError(f"Path does not exist: {raw_input}")

    if os.path.isfile(resolved):
        if resolved.lower().endswith(".zip"):
            size = os.path.getsize(resolved)
            if size > MAX_ZIP_BYTES:
                raise ScanError(f"ZIP file exceeds the {MAX_ZIP_BYTES // (1024 * 1024)} MB safety cap.")
            try:
                blob = _read_regular_capped(resolved, MAX_ZIP_BYTES)
            except OSError as exc:
                raise ScanError(f"Cannot safely read ZIP file: {exc}") from exc
            return scan_zip_bytes(
                    blob,
                    archive_name=os.path.basename(resolved),
                    policy_profile=policy_profile,
                    disabled_rules=disabled_rules,
                    disabled_cats=disabled_cats,
                    custom_rules=custom_rules,
                    suppression_map=suppression_map,
                )
        # Single file scan
        size = os.path.getsize(resolved)
        if size > MAX_SINGLE_FILE_BYTES:
            raise ScanError("File exceeds the 2 MB single-file scan limit.")
        try:
            blob = _read_regular_capped(resolved, MAX_SINGLE_FILE_BYTES)
        except OSError as exc:
            raise ScanError(f"Cannot safely read file: {exc}") from exc
        return _scan_entries(
            [(os.path.basename(resolved), blob)],
            source_type="folder",
            target_name=os.path.basename(resolved),
            policy_profile=policy_profile,
            disabled_rules=disabled_rules,
            disabled_cats=disabled_cats,
            custom_rules=custom_rules,
            suppression_map=suppression_map,
        )

    if not os.path.isdir(resolved):
        raise ScanError(f"Path is not a readable directory or file: {raw_input}")

    root_real = resolved
    entries: List[Tuple[str, bytes]] = []
    warnings: List[str] = []
    count = 0
    total_bytes = 0
    exhausted = False

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if count >= MAX_ZIP_ENTRIES:
                warnings.append(f"Reached {MAX_ZIP_ENTRIES} file limit; remaining files skipped.")
                break
            count += 1
            full_path = os.path.join(dirpath, fname)
            if os.path.islink(full_path):
                warnings.append(f"Skipped symbolic link: {os.path.relpath(full_path, root_real)}")
                continue
            file_real = os.path.realpath(full_path)
            try:
                if os.path.commonpath([root_real, file_real]) != root_real:
                    warnings.append(f"Skipped path escaping scan root: {fname}")
                    continue
            except ValueError:
                warnings.append(f"Skipped cross-volume path: {fname}")
                continue
            rel = os.path.relpath(file_real, root_real)
            try:
                size = os.path.getsize(file_real)
                if size > MAX_SINGLE_FILE_BYTES:
                    warnings.append(f"Skipped oversized file (>2 MB): {rel}")
                    continue
                remaining = MAX_TOTAL_TEXT_BYTES - total_bytes
                if remaining <= 0 or size > remaining:
                    warnings.append("Reached aggregate scan byte limit; remaining files skipped.")
                    exhausted = True
                    break
                blob = _read_regular_capped(file_real, min(MAX_SINGLE_FILE_BYTES, remaining))
                entries.append((rel, blob))
                total_bytes += len(blob)
            except OSError as exc:
                warnings.append(f"Skipped unreadable file ({exc}): {rel}")
        if count >= MAX_ZIP_ENTRIES or exhausted:
            break

    return _scan_entries(
        entries,
        source_type="folder",
        target_name=os.path.basename(root_real) or root_real,
        policy_profile=policy_profile,
        disabled_rules=disabled_rules,
        disabled_cats=disabled_cats,
        custom_rules=custom_rules,
        suppression_map=suppression_map,
        initial_warnings=warnings,
    )


def _is_allowed_github_host(hostname: str) -> bool:
    host = (hostname or "").lower().rstrip(".")
    if host in ALLOWED_GITHUB_HOSTS:
        return True
    return host.endswith(".github.com") or host.endswith(".githubusercontent.com")


def _validate_public_https_url(url: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ScanError("GitHub fetcher only permits HTTPS URLs.")
    host = parsed.hostname or ""
    if not _is_allowed_github_host(host):
        raise ScanError(f"Blocked disallowed redirect/host: {host}")
    if parsed.port not in (None, 443):
        raise ScanError("GitHub fetcher only permits standard HTTPS port 443.")
    # Resolve DNS and block loopback/private/link-local/reserved IPs to resist SSRF/rebinding
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScanError(f"DNS lookup failed for {host}: {exc}") from exc
    if not infos:
        raise ScanError(f"No IP addresses resolved for {host}.")
    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global:
            raise ScanError(f"Blocked non-public IP address ({ip_str}) for {host}.")
    return parsed


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def validate_github_repo_slug(repo_slug: str) -> str:
    """Validate strictly owner/repo format with no path traversal segments."""
    slug = str(repo_slug or "").strip()
    if not GITHUB_REPO_RE.match(slug) or ".." in slug:
        raise ScanError("Invalid GitHub repo format. Expected strictly 'owner/repo'.")
    owner, repo = slug.split("/", 1)
    if owner.startswith(".") or repo.startswith(".") or owner.endswith(".") or repo.endswith("."):
        raise ScanError("Invalid GitHub owner or repository name.")
    return f"{owner}/{repo}"


def scan_github_repo(
    repo_slug: str,
    *,
    policy_profile: str = DEFAULT_POLICY,
    disabled_rules: Optional[Set[str]] = None,
    disabled_cats: Optional[Set[str]] = None,
    custom_rules: Optional[Sequence[Dict[str, object]]] = None,
    suppression_map: Optional[Dict[str, Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Opt-in SSRF-safe HTTPS-only GitHub zipball fetcher (CLI only; never runs by default)."""
    slug = validate_github_repo_slug(repo_slug)
    url = f"https://api.github.com/repos/{slug}/zipball"
    opener = urllib.request.build_opener(_NoRedirectHandler())

    for _ in range(MAX_REDIRECTS + 1):
        _validate_public_https_url(url)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "SkillGuard/1.0.0",
                "Accept": "application/vnd.github+json",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=GITHUB_TIMEOUT_SEC) as resp:
                status = getattr(resp, "status", 200)
                if 300 <= status < 400:
                    loc = resp.headers.get("Location", "")
                    if not loc:
                        raise ScanError("Redirect missing Location header.")
                    url = urllib.parse.urljoin(url, loc)
                    continue
                chunks: List[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_GITHUB_BYTES:
                        raise ScanError("GitHub archive exceeds the 15 MB download cap.")
                    chunks.append(chunk)
                return scan_zip_bytes(
                    b"".join(chunks),
                    archive_name=f"{slug.replace('/', '-')}.zip",
                    source_type="github",
                    policy_profile=policy_profile,
                    disabled_rules=disabled_rules,
                    disabled_cats=disabled_cats,
                    custom_rules=custom_rules,
                    suppression_map=suppression_map,
                )
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                loc = exc.headers.get("Location", "")
                if not loc:
                    raise ScanError("Redirect missing Location header.") from exc
                url = urllib.parse.urljoin(url, loc)
                continue
            raise ScanError(f"GitHub fetch failed with HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise ScanError(f"GitHub fetch failed: {exc.reason}") from exc

    raise ScanError("GitHub fetch aborted: too many redirects.")


def test_rule_live(
    pattern: str,
    sample_text: str,
    *,
    match_type: str = "literal",
    case_sensitive: bool = False,
) -> Dict[str, object]:
    """Safely run a candidate literal/regex pattern against sample text for the Live Rule Tester."""
    compiled = validate_safe_pattern(pattern, match_type=match_type, case_sensitive=case_sensitive)
    text = str(sample_text or "")
    if len(text) > 100_000:
        raise ScanError("Sample text exceeds 100 KB limit for live testing.")
    matches: List[Dict[str, object]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        bounded = raw_line[:MAX_LINE_LENGTH]
        for m in compiled.finditer(bounded):
            matches.append(
                {
                    "line": line_no,
                    "start": m.start(),
                    "end": m.end(),
                    "matched": m.group(0)[:200],
                    "line_text": _escape_invisible_unicode(bounded[:240]),
                }
            )
            if len(matches) >= 50:
                break
        if len(matches) >= 50:
            break
    return {
        "valid": True,
        "match_count": len(matches),
        "matches": matches,
    }
