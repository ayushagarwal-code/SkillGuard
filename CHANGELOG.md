# Changelog

All notable changes to SkillGuard are documented in this file.

## [1.0.5] - 2026-12-31

- Explain score changes by counting repeated matches separately from finding groups, while preserving comparisons when lines move.

## [1.0.4] - 2026-12-30

- Reject ambiguous repeated regex patterns and duplicate ZIP path identities; fail closed on malformed requests.
- Add manual release link and opt-in PWA update reload.

## [1.0.3] - 2026-12-30

- Bound folder reads before allocating aggregate buffers; refuse non-regular files and cap actual reads against concurrent file growth.

## [1.0.2] - 2026-12-29

### Fixed
- Reject malformed or structurally invalid manifest scans as incomplete.
- Gate verdicts on high/critical findings and disclose static-analysis limitations.
- Keep scan, app and installer version surfaces aligned.

## [1.0.0] — 2026-12-29

### Added
- Pure offline static rule engine covering prompt injection, Unicode trojan/bidi controls, shell/code execution, credential & secret access, network & data exfiltration, filesystem/persistence risks, and MCP/plugin manifest audits.
- Multi-source safe intake: local folder/file scanning, hardened `.zip` archive scanning (Zip Slip, symlink, bomb ratio, size & entry caps), raw text pasting, multi-item batch queue, three fictional demo packages, and optional SSRF-safe CLI `--github owner/repo` fetcher.
- Transparent 0–100 Trust Score ring, capped category deductions, empty/binary-only integrity guards, plain-English verdicts, and 7 clickable Permission Summary chips.
- Policy profiles (`Strict (Enterprise)`, `Balanced (Default)`, `Developer (Permissive)`) with CLI `--min-score` / `--fail-under` and `--fail-on` exit gates.
- Rule Pack Manager (toggle categories/rules), custom literal & bounded safe-regex rules (ReDoS-guarded), and Live Rule Tester.
- Fingerprint-keyed suppressions/allowlist with required reason notes that automatically re-alert if matched code changes.
- Interactive Findings Explorer with expandable `±3` line redacted context viewer, plain-English remediation cards (*Why it matters*, *What to check*, *Safer alternative*), and keyboard shortcuts (`/`, `Ctrl+Enter`, `Escape`).
- SQLite scan history (`WAL`, `trusted_schema = OFF`), baseline pinning, Trust Score trend sparkline, side-by-side update diff, file integrity SHA-256 manifest diff, and safe unpinned scan pruning.
- Exports: standalone CSP-clean HTML audit report, SARIF 2.1.0, Markdown PR summary, JSON, and formula-safe CSV.
- Dual Warm Charcoal-Obsidian Dark & Alabaster Light themes with zero-FOUC theme loading.
- Cross-platform GitHub Actions CI (`ubuntu-latest` + `windows-latest`, Python `3.10–3.12`) and Windows PyInstaller release workflow.
