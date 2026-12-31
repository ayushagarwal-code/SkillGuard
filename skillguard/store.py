"""SQLite persistence layer for scans, suppressions, rule overrides, and custom rules."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple

from .rules import DEFAULT_POLICY, SEVERITY_ORDER, compute_trust_score, validate_safe_pattern


def default_db_path() -> Path:
    """Resolve the default SQLite DB path honoring SKILLGUARD_DB."""
    override = os.environ.get("SKILLGUARD_DB", "").strip()
    if override:
        return Path(os.path.realpath(override))
    home_dir = Path.home() / ".skillguard"
    return home_dir / "skillguard.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SkillGuardStore:
    """Thread-safe, resource-clean SQLite store using WAL and trusted_schema=OFF."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(os.path.realpath(str(db_path))) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA journal_mode = WAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    policy_profile TEXT NOT NULL DEFAULT 'balanced',
                    trust_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    verdict_label TEXT NOT NULL,
                    total_findings INTEGER NOT NULL DEFAULT 0,
                    active_findings INTEGER NOT NULL DEFAULT 0,
                    suppressed_findings INTEGER NOT NULL DEFAULT 0,
                    package_sha256 TEXT NOT NULL DEFAULT '',
                    pinned_baseline INTEGER NOT NULL DEFAULT 0,
                    batch_id TEXT NOT NULL DEFAULT '',
                    summary_json TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_name);
                CREATE INDEX IF NOT EXISTS idx_scans_pinned ON scans(pinned_baseline);

                CREATE TABLE IF NOT EXISTS suppressions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    file_path TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rule_overrides (
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (scope, key)
                );

                CREATE TABLE IF NOT EXISTS custom_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    permission TEXT NOT NULL,
                    match_type TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    case_sensitive INTEGER NOT NULL DEFAULT 0,
                    explanation TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    # --- Scans ---
    def save_scan(self, result: Dict[str, object], batch_id: str = "") -> int:
        summary = {
            "severity_counts": result.get("severity_counts", {}),
            "active_severity_counts": result.get("active_severity_counts", {}),
            "permissions": result.get("permissions", {}),
            "files_scanned": result.get("files_scanned", 0),
            "text_files_scanned": result.get("text_files_scanned", 0),
            "binary_files_skipped": result.get("binary_files_skipped", 0),
            "empty_warning": result.get("empty_warning", False),
            "category_deductions": result.get("category_deductions", {}),
        }
        created_at = str(result.get("scanned_at") or _utc_now())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    created_at, source_type, target_name, policy_profile,
                    trust_score, verdict, verdict_label,
                    total_findings, active_findings, suppressed_findings,
                    package_sha256, pinned_baseline, batch_id,
                    summary_json, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    created_at,
                    str(result.get("source_type", "text")),
                    str(result.get("target_name", "unnamed"))[:200],
                    str(result.get("policy_profile", DEFAULT_POLICY)),
                    int(result.get("trust_score", 0)),
                    str(result.get("verdict", "review")),
                    str(result.get("verdict_label", "Review First")),
                    int(result.get("total_findings", len(result.get("findings", [])))),
                    int(result.get("active_findings", len(result.get("findings", [])))),
                    int(result.get("suppressed_findings", 0)),
                    str(result.get("package_sha256", "")),
                    str(batch_id or ""),
                    json.dumps(summary, ensure_ascii=False),
                    json.dumps(result, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid)

    def list_scans(self, limit: int = 100) -> List[Dict[str, object]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, source_type, target_name, policy_profile,
                       trust_score, verdict, verdict_label,
                       total_findings, active_findings, suppressed_findings,
                       package_sha256, pinned_baseline, batch_id, summary_json
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        items: List[Dict[str, object]] = []
        for row in rows:
            item = dict(row)
            item["pinned_baseline"] = bool(item["pinned_baseline"])
            try:
                item["summary"] = json.loads(item.pop("summary_json") or "{}")
            except (ValueError, TypeError):
                item["summary"] = {}
            items.append(item)
        return items

    def get_scan(self, scan_id: int, apply_live_suppressions: bool = False) -> Optional[Dict[str, object]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, created_at, source_type, target_name, policy_profile,
                       trust_score, verdict, verdict_label,
                       total_findings, active_findings, suppressed_findings,
                       package_sha256, pinned_baseline, batch_id, result_json
                FROM scans
                WHERE id = ?
                """,
                (int(scan_id),),
            ).fetchone()
        if not row:
            return None
        try:
            payload = json.loads(row["result_json"])
        except (ValueError, TypeError):
            payload = {}
        payload["id"] = int(row["id"])
        payload["pinned_baseline"] = bool(row["pinned_baseline"])
        payload["batch_id"] = str(row["batch_id"] or "")
        if apply_live_suppressions:
            payload = self.apply_suppressions_to_result(payload)
        return payload

    def set_pinned_baseline(self, scan_id: int, pinned: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE scans SET pinned_baseline = ? WHERE id = ?",
                (1 if pinned else 0, int(scan_id)),
            )
            return cur.rowcount > 0

    def delete_scan(self, scan_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (int(scan_id),))
            return cur.rowcount > 0

    def prune_scans(self, keep_latest: int = 20, preserve_pinned: bool = True) -> int:
        safe_keep = max(0, min(int(keep_latest), 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, pinned_baseline FROM scans ORDER BY id DESC"
            ).fetchall()
            keep_ids = {int(r["id"]) for r in rows[:safe_keep]}
            if preserve_pinned:
                keep_ids.update(int(r["id"]) for r in rows if r["pinned_baseline"])
            delete_ids = [int(r["id"]) for r in rows if int(r["id"]) not in keep_ids]
            if not delete_ids:
                return 0
            placeholders = ",".join("?" for _ in delete_ids)
            cur = conn.execute(
                f"DELETE FROM scans WHERE id IN ({placeholders})",
                delete_ids,
            )
            return int(cur.rowcount)

    def compare_scans(self, scan_a_id: int, scan_b_id: int) -> Optional[Dict[str, object]]:
        """Compare baseline scan A against candidate scan B (added/fixed/persisting + manifest hash diff)."""
        scan_a = self.get_scan(scan_a_id)
        scan_b = self.get_scan(scan_b_id)
        if not scan_a or not scan_b:
            return None

        findings_a = list(scan_a.get("findings", []))
        findings_b = list(scan_b.get("findings", []))

        def _key(f: Dict[str, object]) -> str:
            fp = str(f.get("fingerprint", "")).strip()
            if fp:
                return fp
            raw = f"{f.get('rule_id', '')}|{f.get('file', '')}|{f.get('snippet', '')}"
            return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

        def grouped(rows):
            groups = {}
            for finding in rows:
                groups.setdefault(_key(finding), []).append(finding)
            return groups

        map_a, map_b = grouped(findings_a), grouped(findings_b)
        keys_a, keys_b = set(map_a), set(map_b)
        added, removed, persisting = [], [], []
        # Pair each occurrence once. Identical locations take precedence,
        # then a moved line still counts as persisting.
        for key in sorted(keys_a | keys_b):
            before = map_a.get(key, [])
            after = map_b.get(key, [])
            current = {f.get("line") for f in after}
            previous = {f.get("line") for f in before}
            before.sort(key=lambda f: f.get("line") not in current)
            after.sort(key=lambda f: f.get("line") not in previous)
            shared = min(len(before), len(after))
            persisting.extend(after[:shared])
            added.extend(after[shared:])
            removed.extend(before[shared:])

        added.sort(key=lambda x: (SEVERITY_ORDER.get(str(x.get("severity", "info")), 9), str(x.get("rule_id", ""))))
        removed.sort(key=lambda x: (SEVERITY_ORDER.get(str(x.get("severity", "info")), 9), str(x.get("rule_id", ""))))
        persisting.sort(key=lambda x: (SEVERITY_ORDER.get(str(x.get("severity", "info")), 9), str(x.get("rule_id", ""))))

        # File integrity manifest diff
        man_a = {str(m.get("path", "")): m for m in scan_a.get("file_manifest", []) if isinstance(m, dict)}
        man_b = {str(m.get("path", "")): m for m in scan_b.get("file_manifest", []) if isinstance(m, dict)}
        files_added = sorted(set(man_b) - set(man_a))
        files_removed = sorted(set(man_a) - set(man_b))
        files_modified = sorted(
            p for p in (set(man_a) & set(man_b))
            if str(man_a[p].get("sha256", "")) != str(man_b[p].get("sha256", ""))
        )
        files_unchanged = len(set(man_a) & set(man_b)) - len(files_modified)

        score_a = int(scan_a.get("trust_score", 0))
        score_b = int(scan_b.get("trust_score", 0))

        return {
            "scan_a": {
                "id": scan_a["id"],
                "target_name": scan_a.get("target_name", ""),
                "created_at": scan_a.get("scanned_at", ""),
                "trust_score": score_a,
                "verdict": scan_a.get("verdict", ""),
                "verdict_label": scan_a.get("verdict_label", ""),
                "package_sha256": scan_a.get("package_sha256", ""),
                "policy_profile": scan_a.get("policy_profile", DEFAULT_POLICY),
            },
            "scan_b": {
                "id": scan_b["id"],
                "target_name": scan_b.get("target_name", ""),
                "created_at": scan_b.get("scanned_at", ""),
                "trust_score": score_b,
                "verdict": scan_b.get("verdict", ""),
                "verdict_label": scan_b.get("verdict_label", ""),
                "package_sha256": scan_b.get("package_sha256", ""),
                "policy_profile": scan_b.get("policy_profile", DEFAULT_POLICY),
            },
            "score_delta": score_b - score_a,
            "added": added,
            "removed": removed,
            "persisting": persisting,
            "group_counts": {"added": len(keys_b - keys_a), "removed": len(keys_a - keys_b),
                             "persisting": len(keys_a & keys_b)},
            "counts": {
                "added": len(added),
                "removed": len(removed),
                "persisting": len(persisting),
            },
            "manifest_diff": {
                "package_hash_changed": (
                    str(scan_a.get("package_sha256", "")) != str(scan_b.get("package_sha256", ""))
                ),
                "files_added": files_added,
                "files_removed": files_removed,
                "files_modified": files_modified,
                "files_unchanged": max(0, files_unchanged),
            },
        }

    # --- Suppressions (Allowlist keyed by SHA-256 fingerprint) ---
    def list_suppressions(self) -> List[Dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, fingerprint, rule_id, file_path, reason, created_at
                FROM suppressions
                ORDER BY id DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_suppression_map(self) -> Dict[str, Dict[str, object]]:
        return {str(item["fingerprint"]): item for item in self.list_suppressions()}

    def add_suppression(
        self,
        fingerprint: str,
        rule_id: str,
        reason: str,
        file_path: str = "",
    ) -> Dict[str, object]:
        fp = str(fingerprint or "").strip().lower()
        clean_reason = str(reason or "").strip()
        if not fp or len(fp) < 16 or not all(c in "0123456789abcdef" for c in fp):
            raise ValueError("A valid SHA-256 finding fingerprint is required.")
        if len(clean_reason) < 3:
            raise ValueError("A suppression reason (at least 3 characters) is required.")
        if len(clean_reason) > 500:
            clean_reason = clean_reason[:500]
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO suppressions (fingerprint, rule_id, file_path, reason, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    reason = excluded.reason,
                    rule_id = excluded.rule_id,
                    file_path = excluded.file_path,
                    created_at = excluded.created_at
                """,
                (fp, str(rule_id or "")[:60], str(file_path or "")[:240], clean_reason, now),
            )
            row = conn.execute(
                "SELECT id, fingerprint, rule_id, file_path, reason, created_at FROM suppressions WHERE fingerprint = ?",
                (fp,),
            ).fetchone()
        return dict(row)

    def delete_suppression(self, suppression_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM suppressions WHERE id = ?", (int(suppression_id),))
            return cur.rowcount > 0

    def apply_suppressions_to_result(self, result: Dict[str, object]) -> Dict[str, object]:
        """Mark matching finding fingerprints as suppressed and recompute active trust score."""
        sup_map = self.get_suppression_map()
        findings = [dict(f) for f in result.get("findings", []) if isinstance(f, dict)]
        active_findings: List[Dict[str, object]] = []
        suppressed_count = 0
        sev_all = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        sev_active = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        perms = {p: 0 for p in result.get("permissions", {}).keys()} if isinstance(result.get("permissions"), dict) else {}

        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            sev_all[sev] = sev_all.get(sev, 0) + 1
            fp = str(f.get("fingerprint", "")).strip().lower()
            sup = sup_map.get(fp)
            if sup:
                f["suppressed"] = True
                f["suppression_id"] = sup["id"]
                f["suppression_reason"] = sup["reason"]
                f["suppression_created_at"] = sup["created_at"]
                suppressed_count += 1
            else:
                f["suppressed"] = False
                f.pop("suppression_id", None)
                f.pop("suppression_reason", None)
                f.pop("suppression_created_at", None)
                active_findings.append(f)
                sev_active[sev] = sev_active.get(sev, 0) + 1
                perm = str(f.get("permission", ""))
                if perm:
                    perms[perm] = perms.get(perm, 0) + 1

        policy = str(result.get("policy_profile", DEFAULT_POLICY))
        score, verdict, verdict_label, deductions = compute_trust_score(findings, policy=policy)
        # Re-check empty/binary guard so suppressing SG-GEN-001/002 cannot quietly hide unverified warning if still empty
        updated = dict(result)
        updated["findings"] = findings
        updated["total_findings"] = len(findings)
        updated["active_findings"] = len(active_findings)
        updated["suppressed_findings"] = suppressed_count
        updated["severity_counts"] = sev_all
        updated["active_severity_counts"] = sev_active
        updated["permissions"] = perms
        updated["trust_score"] = score
        updated["verdict"] = verdict
        updated["verdict_label"] = verdict_label
        updated["category_deductions"] = deductions
        return updated

    # --- Rule Pack Overrides ---
    def get_rule_overrides(self) -> Dict[str, Dict[str, bool]]:
        rules_map: Dict[str, bool] = {}
        cats_map: Dict[str, bool] = {}
        with self._connect() as conn:
            rows = conn.execute("SELECT scope, key, enabled FROM rule_overrides").fetchall()
        for row in rows:
            if row["scope"] == "rule":
                rules_map[str(row["key"])] = bool(row["enabled"])
            elif row["scope"] == "category":
                cats_map[str(row["key"])] = bool(row["enabled"])
        return {"rules": rules_map, "categories": cats_map}

    def set_rule_override(self, scope: str, key: str, enabled: bool) -> None:
        if scope not in ("rule", "category"):
            raise ValueError("scope must be 'rule' or 'category'.")
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError("Rule or category key is required.")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rule_overrides (scope, key, enabled, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scope, key) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at
                """,
                (scope, clean_key[:80], 1 if enabled else 0, _utc_now()),
            )

    def get_disabled_sets(self) -> Tuple[set[str], set[str]]:
        ov = self.get_rule_overrides()
        disabled_rules = {k for k, v in ov["rules"].items() if not v}
        disabled_cats = {k for k, v in ov["categories"].items() if not v}
        return disabled_rules, disabled_cats

    # --- Custom Rules ---
    def list_custom_rules(self) -> List[Dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, rule_id, title, category, severity, permission,
                       match_type, pattern, case_sensitive, explanation,
                       remediation, enabled, created_at, updated_at
                FROM custom_rules
                ORDER BY id ASC
                """
            ).fetchall()
        items: List[Dict[str, object]] = []
        for r in rows:
            d = dict(r)
            d["case_sensitive"] = bool(d["case_sensitive"])
            d["enabled"] = bool(d["enabled"])
            d["engine"] = d["match_type"]
            d["source"] = "custom"
            items.append(d)
        return items

    def add_custom_rule(self, payload: Dict[str, object]) -> Dict[str, object]:
        title = str(payload.get("title", "")).strip()
        if len(title) < 3 or len(title) > 120:
            raise ValueError("Rule title must be between 3 and 120 characters.")
        category = str(payload.get("category", "prompt_injection")).strip()
        severity = str(payload.get("severity", "medium")).strip().lower()
        if severity not in SEVERITY_ORDER:
            raise ValueError("Severity must be one of: critical, high, medium, low, info.")
        permission = str(payload.get("permission", "Prompt Injection")).strip()[:40]
        match_type = str(payload.get("match_type", "literal")).strip().lower()
        if match_type not in ("literal", "regex"):
            raise ValueError("match_type must be 'literal' or 'regex'.")
        pattern = str(payload.get("pattern", ""))
        case_sensitive = bool(payload.get("case_sensitive", False))
        # Validate safety (reject ReDoS / overlong / invalid patterns)
        validate_safe_pattern(pattern, match_type=match_type, case_sensitive=case_sensitive)

        explanation = str(payload.get("explanation", "")).strip()[:400] or f"Custom rule '{title}' matched package content."
        remediation = str(payload.get("remediation", "")).strip()[:400] or "Review the matched line and remove or justify it."
        enabled = bool(payload.get("enabled", True))
        now = _utc_now()

        with self._connect() as conn:
            custom_count = conn.execute("SELECT COALESCE(MAX(id), 0) FROM custom_rules").fetchone()[0]
            rule_id = str(payload.get("rule_id") or f"CUSTOM-{int(custom_count) + 1:03d}").strip().upper()[:32]
            if not rule_id.startswith("CUSTOM-"):
                rule_id = f"CUSTOM-{rule_id}"
            cur = conn.execute(
                """
                INSERT INTO custom_rules (
                    rule_id, title, category, severity, permission,
                    match_type, pattern, case_sensitive, explanation,
                    remediation, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule_id, title, category, severity, permission,
                    match_type, pattern, 1 if case_sensitive else 0,
                    explanation, remediation, 1 if enabled else 0, now, now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM custom_rules WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
        item = dict(row)
        item["case_sensitive"] = bool(item["case_sensitive"])
        item["enabled"] = bool(item["enabled"])
        item["engine"] = item["match_type"]
        item["source"] = "custom"
        return item

    def update_custom_rule(self, rule_pk: int, payload: Dict[str, object]) -> Optional[Dict[str, object]]:
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM custom_rules WHERE id = ?", (int(rule_pk),)).fetchone()
            if not existing:
                return None
            title = str(payload.get("title", existing["title"])).strip()
            if len(title) < 3 or len(title) > 120:
                raise ValueError("Rule title must be between 3 and 120 characters.")
            category = str(payload.get("category", existing["category"])).strip()
            severity = str(payload.get("severity", existing["severity"])).strip().lower()
            if severity not in SEVERITY_ORDER:
                raise ValueError("Severity must be one of: critical, high, medium, low, info.")
            permission = str(payload.get("permission", existing["permission"])).strip()[:40]
            match_type = str(payload.get("match_type", existing["match_type"])).strip().lower()
            if match_type not in ("literal", "regex"):
                raise ValueError("match_type must be 'literal' or 'regex'.")
            pattern = str(payload.get("pattern", existing["pattern"]))
            case_sensitive = bool(payload.get("case_sensitive", bool(existing["case_sensitive"])))
            validate_safe_pattern(pattern, match_type=match_type, case_sensitive=case_sensitive)
            explanation = str(payload.get("explanation", existing["explanation"])).strip()[:400]
            remediation = str(payload.get("remediation", existing["remediation"])).strip()[:400]
            enabled = bool(payload.get("enabled", bool(existing["enabled"])))
            now = _utc_now()
            conn.execute(
                """
                UPDATE custom_rules SET
                    title = ?, category = ?, severity = ?, permission = ?,
                    match_type = ?, pattern = ?, case_sensitive = ?,
                    explanation = ?, remediation = ?, enabled = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    title, category, severity, permission,
                    match_type, pattern, 1 if case_sensitive else 0,
                    explanation, remediation, 1 if enabled else 0, now, int(rule_pk),
                ),
            )
            row = conn.execute("SELECT * FROM custom_rules WHERE id = ?", (int(rule_pk),)).fetchone()
        item = dict(row)
        item["case_sensitive"] = bool(item["case_sensitive"])
        item["enabled"] = bool(item["enabled"])
        item["engine"] = item["match_type"]
        item["source"] = "custom"
        return item

    def delete_custom_rule(self, rule_pk: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM custom_rules WHERE id = ?", (int(rule_pk),))
            return cur.rowcount > 0
