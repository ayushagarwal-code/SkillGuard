"""Hardened loopback Flask web server and REST API for SkillGuard."""

from __future__ import annotations

import hmac
import re
import secrets
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    session,
)
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from . import __app_name__, __version__
from .report import export_csv, export_html, export_json, export_markdown, export_sarif
from .rules import (
    CATEGORY_META,
    DEFAULT_POLICY,
    DEMO_PACKAGES,
    POLICY_PROFILES,
    list_all_rules,
    list_policy_profiles,
)
from .scanner import (
    MAX_ZIP_BYTES,
    ScanError,
    scan_demo,
    scan_folder,
    scan_text,
    scan_zip_bytes,
    test_rule_live,
)
from .store import SkillGuardStore

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5068
MAX_BATCH_FILES = 15

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

_SAFE_DOWNLOAD_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_filename(name: str, ext: str) -> str:
    stem = _SAFE_DOWNLOAD_RE.sub("_", str(name or "skillguard-report")).strip("._-") or "skillguard-report"
    return f"skillguard-{stem[:64]}.{ext}"


def _allowed_hosts(port: int, testing: bool) -> set[str]:
    hosts = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
    }
    if testing:
        hosts.update({"localhost", "127.0.0.1", "[::1]"})
    return hosts


def _get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def _validate_policy(raw: object) -> str:
    val = str(raw or DEFAULT_POLICY).strip().lower()
    return val if val in POLICY_PROFILES else DEFAULT_POLICY


def _scan_kwargs(store: SkillGuardStore, policy: str) -> Dict[str, object]:
    disabled_rules, disabled_cats = store.get_disabled_sets()
    return {
        "policy_profile": policy,
        "disabled_rules": disabled_rules,
        "disabled_cats": disabled_cats,
        "custom_rules": store.list_custom_rules(),
        "suppression_map": store.get_suppression_map(),
    }


def _export_payload(result: Dict[str, object], fmt: str) -> Tuple[str, str, str]:
    clean_fmt = fmt.lower()
    if clean_fmt == "html":
        return export_html(result), "text/html; charset=utf-8", "html"
    if clean_fmt == "json":
        return export_json(result), "application/json; charset=utf-8", "json"
    if clean_fmt == "csv":
        return export_csv(result), "text/csv; charset=utf-8", "csv"
    if clean_fmt in ("md", "markdown"):
        return export_markdown(result), "text/markdown; charset=utf-8", "md"
    if clean_fmt == "sarif":
        return export_sarif(result), "application/sarif+json; charset=utf-8", "sarif.json"
    raise ScanError(f"Unsupported export format: {fmt}")


def create_app(
    *,
    db_path: Optional[Path | str] = None,
    port: int = DEFAULT_PORT,
    testing: bool = False,
) -> Flask:
    """Create and configure the SkillGuard Flask application."""
    base_dir = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(base_dir / "templates"),
        static_folder=str(base_dir / "static"),
        static_url_path="/static",
    )
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=45 * 1024 * 1024,
        TESTING=testing,
        SKILLGUARD_PORT=int(port),
    )

    store = SkillGuardStore(db_path=db_path)
    app.extensions["skillguard_store"] = store
    allowed_hosts = _allowed_hosts(int(port), testing=testing)

    @app.before_request
    def _security_gates() -> Optional[Response]:
        req_host = (request.host or "").strip().lower()
        if req_host not in allowed_hosts:
            return jsonify({"error": f"Disallowed Host header: {request.host}"}), 400  # type: ignore[return-value]

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("Origin", "").strip()
            if origin:
                from urllib.parse import urlsplit

                try:
                    parsed = urlsplit(origin)
                    origin_host = (parsed.netloc or "").lower()
                    valid_origin = parsed.scheme in ("http", "https") and origin_host in allowed_hosts
                except ValueError:
                    valid_origin = False
                if not valid_origin:
                    return jsonify({"error": "Cross-origin request rejected."}), 403  # type: ignore[return-value]

            expected = session.get("_csrf_token")
            provided = (
                request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
                or ""
            )
            if not isinstance(expected, str) or not provided or not hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8")):
                return jsonify({"error": "Missing or invalid CSRF token."}), 403  # type: ignore[return-value]
        return None

    @app.after_request
    def _apply_headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = STRICT_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(RequestEntityTooLarge)
    def _handle_large(_err: RequestEntityTooLarge):
        return jsonify({"error": "Upload exceeds maximum allowed size (45 MB total / 25 MB per archive)."}), 413

    @app.errorhandler(ScanError)
    def _handle_scan_error(err: ScanError):
        return jsonify({"error": str(err)}), 400

    @app.errorhandler(ValueError)
    def _handle_value_error(err: ValueError):
        return jsonify({"error": str(err)}), 400

    @app.errorhandler(HTTPException)
    def _handle_http_exc(err: HTTPException):
        if request.path.startswith("/api/"):
            return jsonify({"error": err.description or err.name}), err.code or 500
        return err

    @app.errorhandler(Exception)
    def _handle_unexpected(err: Exception):
        app.logger.exception("Unhandled SkillGuard error: %s", err)
        if request.path.startswith("/api/"):
            return jsonify({"error": "An internal error occurred while processing the request."}), 500
        return Response("Internal server error", status=500, mimetype="text/plain")

    # --- Pages ---
    @app.get("/")
    def index():
        return render_template(
            "index.html",
            app_name=__app_name__,
            version=__version__,
            port=int(port),
            csrf_token=_get_csrf_token(),
        )

    # --- Meta & Health ---
    @app.get("/api/health")
    def api_health():
        return jsonify({"status": "ok", "app": __app_name__, "version": __version__})

    @app.get("/api/meta")
    def api_meta():
        demos = [
            {
                "id": k,
                "name": v["name"],
                "label": v["label"],
                "description": v["description"],
                "file_count": len(v["files"]),  # type: ignore[arg-type]
            }
            for k, v in DEMO_PACKAGES.items()
        ]
        return jsonify({
            "app": __app_name__,
            "version": __version__,
            "csrf_token": _get_csrf_token(),
            "policies": list_policy_profiles(),
            "categories": [
                {"id": cid, "label": meta["label"], "permission": meta["permission"], "cap": meta["cap"], "description": meta["description"]}
                for cid, meta in CATEGORY_META.items()
            ],
            "demos": demos,
            "limits": {
                "max_zip_mb": MAX_ZIP_BYTES // (1024 * 1024),
                "max_entries": 1000,
                "max_batch_files": MAX_BATCH_FILES,
            },
        })

    # --- Scanning Endpoints ---
    @app.post("/api/scan/folder")
    def api_scan_folder():
        body = request.get_json(silent=True) or {}
        path_val = str(body.get("path", "")).strip()
        policy = _validate_policy(body.get("policy"))
        result = scan_folder(path_val, **_scan_kwargs(store, policy))  # type: ignore[arg-type]
        scan_id = store.save_scan(result)
        result["id"] = scan_id
        result["pinned_baseline"] = False
        return jsonify(result)

    @app.post("/api/scan/text")
    def api_scan_text():
        body = request.get_json(silent=True) or {}
        raw_text = str(body.get("text", ""))
        filename = str(body.get("filename", "SKILL.md")).strip() or "SKILL.md"
        policy = _validate_policy(body.get("policy"))
        result = scan_text(raw_text, filename=filename, **_scan_kwargs(store, policy))  # type: ignore[arg-type]
        scan_id = store.save_scan(result)
        result["id"] = scan_id
        result["pinned_baseline"] = False
        return jsonify(result)

    @app.post("/api/scan/demo")
    def api_scan_demo():
        body = request.get_json(silent=True) or {}
        demo_id = str(body.get("demo_id", "malicious")).strip().lower()
        policy = _validate_policy(body.get("policy"))
        result = scan_demo(demo_id, **_scan_kwargs(store, policy))  # type: ignore[arg-type]
        scan_id = store.save_scan(result)
        result["id"] = scan_id
        result["pinned_baseline"] = False
        return jsonify(result)

    @app.post("/api/scan/zip")
    def api_scan_zip():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            raise ScanError("No .zip archive uploaded.")
        policy = _validate_policy(request.form.get("policy"))
        data = upload.read(MAX_ZIP_BYTES + 1)
        if len(data) > MAX_ZIP_BYTES:
            raise ScanError(f"ZIP archive exceeds the {MAX_ZIP_BYTES // (1024 * 1024)} MB safety cap.")
        result = scan_zip_bytes(data, archive_name=upload.filename, **_scan_kwargs(store, policy))  # type: ignore[arg-type]
        scan_id = store.save_scan(result)
        result["id"] = scan_id
        result["pinned_baseline"] = False
        return jsonify(result)

    @app.post("/api/scan/batch")
    def api_scan_batch():
        files = request.files.getlist("files")
        if not files:
            raise ScanError("Upload at least one .zip or source file for batch scanning.")
        if len(files) > MAX_BATCH_FILES:
            raise ScanError(f"Batch queue accepts up to {MAX_BATCH_FILES} files at once.")
        policy = _validate_policy(request.form.get("policy"))
        batch_id = f"batch-{uuid.uuid4().hex[:10]}"
        kwargs = _scan_kwargs(store, policy)
        items: List[Dict[str, object]] = []
        errors: List[Dict[str, str]] = []

        for fobj in files:
            fname = Path(fobj.filename or "unnamed").name
            if not fname:
                continue
            try:
                blob = fobj.read(MAX_ZIP_BYTES + 1)
                if len(blob) > MAX_ZIP_BYTES:
                    raise ScanError(f"File exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB cap.")
                if fname.lower().endswith(".zip"):
                    res = scan_zip_bytes(blob, archive_name=fname, source_type="batch", **kwargs)  # type: ignore[arg-type]
                else:
                    text_val = blob.decode("utf-8", errors="replace")
                    res = scan_text(text_val, filename=fname, **kwargs)  # type: ignore[arg-type]
                    res["source_type"] = "batch"
                scan_id = store.save_scan(res, batch_id=batch_id)
                items.append({
                    "id": scan_id,
                    "target_name": res["target_name"],
                    "trust_score": res["trust_score"],
                    "verdict": res["verdict"],
                    "verdict_label": res["verdict_label"],
                    "active_findings": res["active_findings"],
                    "suppressed_findings": res["suppressed_findings"],
                    "files_scanned": res["files_scanned"],
                    "package_sha256": res["package_sha256"],
                })
            except ScanError as exc:
                errors.append({"file": fname, "error": str(exc)})

        if not items and errors:
            return jsonify({"batch_id": batch_id, "items": [], "errors": errors, "error": errors[0]["error"]}), 400
        return jsonify({"batch_id": batch_id, "policy_profile": policy, "items": items, "errors": errors})

    # --- History, Baseline Pinning, Prune & Diff ---
    @app.get("/api/scans")
    def api_list_scans():
        limit = request.args.get("limit", default=100, type=int) or 100
        scans = store.list_scans(limit=limit)
        # Chronological trend sparkline (oldest -> newest, up to 20 points)
        trend = [
            {
                "id": s["id"],
                "target_name": s["target_name"],
                "trust_score": s["trust_score"],
                "verdict": s["verdict"],
                "created_at": s["created_at"],
                "pinned_baseline": s["pinned_baseline"],
            }
            for s in reversed(scans[:20])
        ]
        return jsonify({"scans": scans, "trend": trend})

    @app.get("/api/scans/<int:scan_id>")
    def api_get_scan(scan_id: int):
        scan = store.get_scan(scan_id, apply_live_suppressions=True)
        if not scan:
            return jsonify({"error": "Scan not found."}), 404
        return jsonify(scan)

    @app.post("/api/scans/<int:scan_id>/pin")
    def api_pin_scan(scan_id: int):
        body = request.get_json(silent=True) or {}
        pinned = bool(body.get("pinned", True))
        ok = store.set_pinned_baseline(scan_id, pinned=pinned)
        if not ok:
            return jsonify({"error": "Scan not found."}), 404
        return jsonify({"id": scan_id, "pinned_baseline": pinned})

    @app.delete("/api/scans/<int:scan_id>")
    def api_delete_scan(scan_id: int):
        ok = store.delete_scan(scan_id)
        if not ok:
            return jsonify({"error": "Scan not found."}), 404
        return jsonify({"deleted": scan_id})

    @app.post("/api/scans/prune")
    def api_prune_scans():
        body = request.get_json(silent=True) or {}
        keep_latest = int(body.get("keep_latest", 20))
        preserve_pinned = bool(body.get("preserve_pinned", True))
        removed = store.prune_scans(keep_latest=keep_latest, preserve_pinned=preserve_pinned)
        return jsonify({"removed": removed, "keep_latest": keep_latest, "preserve_pinned": preserve_pinned})

    @app.get("/api/diff")
    def api_diff():
        a_id = request.args.get("a", type=int)
        b_id = request.args.get("b", type=int)
        if not a_id or not b_id:
            raise ScanError("Provide both scan IDs: ?a=<baseline_id>&b=<target_id>.")
        diff = store.compare_scans(a_id, b_id)
        if diff is None:
            return jsonify({"error": "One or both scans were not found."}), 404
        return jsonify(diff)

    # --- Exports ---
    @app.get("/api/export/<int:scan_id>/<fmt>")
    def api_export_scan(scan_id: int, fmt: str):
        scan = store.get_scan(scan_id, apply_live_suppressions=True)
        if not scan:
            return jsonify({"error": "Scan not found."}), 404
        body, mimetype, ext = _export_payload(scan, fmt)
        dl_name = _safe_filename(str(scan.get("target_name", f"scan-{scan_id}")), ext)
        resp = Response(body, status=200, mimetype=mimetype)
        resp.headers["Content-Disposition"] = f'attachment; filename="{dl_name}"'
        return resp

    # --- Suppressions ---
    @app.get("/api/suppressions")
    def api_list_suppressions():
        return jsonify({"suppressions": store.list_suppressions()})

    @app.post("/api/suppressions")
    def api_add_suppression():
        body = request.get_json(silent=True) or {}
        item = store.add_suppression(
            fingerprint=str(body.get("fingerprint", "")),
            rule_id=str(body.get("rule_id", "")),
            file_path=str(body.get("file_path", "")),
            reason=str(body.get("reason", "")),
        )
        updated_scan = None
        scan_id = body.get("scan_id")
        if scan_id is not None:
            try:
                updated_scan = store.get_scan(int(scan_id), apply_live_suppressions=True)
            except (ValueError, TypeError):
                updated_scan = None
        return jsonify({"suppression": item, "scan": updated_scan}), 201

    @app.delete("/api/suppressions/<int:sup_id>")
    def api_delete_suppression(sup_id: int):
        ok = store.delete_suppression(sup_id)
        if not ok:
            return jsonify({"error": "Suppression not found."}), 404
        updated_scan = None
        scan_id = request.args.get("scan_id", type=int)
        if scan_id:
            updated_scan = store.get_scan(scan_id, apply_live_suppressions=True)
        return jsonify({"deleted": sup_id, "scan": updated_scan})

    # --- Rules Manager & Live Tester ---
    @app.get("/api/rules")
    def api_get_rules():
        overrides = store.get_rule_overrides()
        cat_ov = overrides["categories"]
        rule_ov = overrides["rules"]
        builtins = []
        for r in list_all_rules():
            item = dict(r)
            cat_enabled = cat_ov.get(item["category"], True)
            rule_enabled = rule_ov.get(item["rule_id"], True)
            item["category_enabled"] = cat_enabled
            item["enabled"] = bool(cat_enabled and rule_enabled)
            item["rule_enabled"] = rule_enabled
            builtins.append(item)
        categories = [
            {
                "id": cid,
                "label": meta["label"],
                "permission": meta["permission"],
                "cap": meta["cap"],
                "description": meta["description"],
                "enabled": cat_ov.get(cid, True),
            }
            for cid, meta in CATEGORY_META.items()
        ]
        return jsonify({
            "builtin_rules": builtins,
            "custom_rules": store.list_custom_rules(),
            "categories": categories,
            "policies": list_policy_profiles(),
        })

    @app.post("/api/rules/toggle")
    def api_toggle_rule():
        body = request.get_json(silent=True) or {}
        scope = str(body.get("scope", "rule")).strip().lower()
        key = str(body.get("key", "")).strip()
        enabled = bool(body.get("enabled", True))
        store.set_rule_override(scope, key, enabled)
        return jsonify({"scope": scope, "key": key, "enabled": enabled})

    @app.post("/api/rules/custom")
    def api_add_custom_rule():
        body = request.get_json(silent=True) or {}
        created = store.add_custom_rule(body)
        return jsonify(created), 201

    @app.put("/api/rules/custom/<int:rule_pk>")
    def api_update_custom_rule(rule_pk: int):
        body = request.get_json(silent=True) or {}
        updated = store.update_custom_rule(rule_pk, body)
        if not updated:
            return jsonify({"error": "Custom rule not found."}), 404
        return jsonify(updated)

    @app.delete("/api/rules/custom/<int:rule_pk>")
    def api_delete_custom_rule(rule_pk: int):
        ok = store.delete_custom_rule(rule_pk)
        if not ok:
            return jsonify({"error": "Custom rule not found."}), 404
        return jsonify({"deleted": rule_pk})

    @app.post("/api/rules/test")
    def api_test_rule():
        body = request.get_json(silent=True) or {}
        result = test_rule_live(
            pattern=str(body.get("pattern", "")),
            sample_text=str(body.get("sample_text", "")),
            match_type=str(body.get("match_type", "literal")).strip().lower(),
            case_sensitive=bool(body.get("case_sensitive", False)),
        )
        return jsonify(result)

    return app
