# SkillGuard

**100% offline AI Skill, Plugin & MCP Server Security Auditor.**

SkillGuard inspects local folders, `.zip` archives, pasted `SKILL.md` / script / `mcp.json` / `package.json` snippets, or opt-in GitHub repositories using a fast, zero-LLM static rule engine. It **never executes** scanned code, scripts, or manifests.

![SkillGuard Demo](1798805348229.gif)

![SkillGuard Dark Dashboard](docs/screenshot.png)

## Features

- **Multi-Source Safe Intake**
  - Scan local folders or single files (`os.path.realpath()` validated).
  - Upload `.zip` archives hardened against Zip Slip (`../`, absolute paths, drive letters), symbolic links, zip bombs (`>100×` ratio), `25 MB` archive cap, and `1,000` entry limit.
  - Paste raw `SKILL.md`, script, `mcp.json`, `plugin.json`, or `package.json` text.
  - Batch multi-item queue (up to 15 `.zip` or source files per run).
  - Three built-in fictional, inert demo scans (**Safe**, **Review**, **Malicious**).
  - Optional CLI-only `--github owner/repo` fetcher (SSRF-safe HTTPS-only GitHub zipball download, allowlisted redirects, private IP blocking, `15 MB` cap).
- **Deep Static Rule Engine**
  - **Prompt Injection & Social Engineering:** instruction overrides, covert exfiltration directives, hidden HTML comments, obfuscated eval/exec strings, and safe in-memory base64 payload inspection.
  - **Unicode Trojan Detection:** invisible zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`, embedded BOM) and bidirectional Trojan Source overrides (`U+202A–U+202E`, `U+2066–U+2069`).
  - **Shell & Code Execution:** piped remote scripts (`curl | sh`, `iwr | iex`), encoded PowerShell, `subprocess(..., shell=True)`, `os.system`, `eval`/`exec`, `child_process`, dynamic `Function(...)`, and unpinned installs.
  - **Credential & Secret Access:** `.ssh`, `.aws`, `.env`, API token env vars, browser cookie/password DBs, Windows Credential Manager, and macOS Keychain.
  - **Network & Data Exfiltration:** webhooks (Discord/Slack/Telegram), ngrok/tunnels, pastebins, external raw IP URLs, suspicious TLDs, DNS tunneling patterns, and outbound POST of env/files.
  - **Filesystem & Persistence:** system paths (`/etc`, `System32`), recursive deletes, shell RC profiles, Startup folders, cron, systemd, and Windows Registry Run keys.
  - **MCP / Plugin Manifest Audit:** structured inspection of `mcp.json`, `plugin.json`, and `package.json` for lifecycle scripts (`postinstall`), shell wrappers, unpinned `npx`/`pip`/`uvx`, secret env forwarding, and wildcard permissions.
- **Transparent 0–100 Trust Score & Plain-English Verdict**
  - No flagged risks detected · Review first · Do not install. High/critical findings and incomplete scans override score bands; static analysis is not a safety guarantee.
  - Itemized capped category deductions with **empty / binary-only guard** (never falsely marks empty input safe).
  - Clickable Permission Summary chips (`Shell`, `Network`, `Env / Secrets`, `File Write`, `Persistence`, `Unicode Tricks`, `Prompt Injection`).
- **Rule Pack Manager, Custom Rules & Live Tester**
  - Toggle individual rules or whole categories on/off.
  - Create, edit, enable/disable, and delete custom literal or bounded regex rules (rejects nested quantifiers / ReDoS patterns).
  - Live Rule Tester right in the UI.
- **Fingerprint-Keyed Suppressions (Allowlist)**
  - Suppress verified false positives with a required reason note keyed to each finding's SHA-256 fingerprint.
  - Unchanged code stays suppressed across line shifts; modified code automatically re-alerts.
- **Policy Profiles & CI Exit Gates**
  - `Strict (Enterprise)`, `Balanced (Default)`, and `Developer (Permissive)`.
  - CLI `--min-score` / `--fail-under` and `--fail-on {critical,high,medium,low,none}` exit codes.
- **Interactive Findings, Context Viewer & Remediation Cards**
  - Filter by severity, category, file, permission chip, or status (`All` / `Active` / `Suppressed`), plus live search (`/`).
  - Expandable `±3` line redacted context viewer with `[U+XXXX]` tags for invisible Unicode.
  - Plain-English **Why it matters**, **What to check**, and **Safer alternative** cards on every finding.
- **History, Baseline Pinning, Sparkline, Diff & SHA-256 Manifest**
  - SQLite persistence (`WAL`, `PRAGMA trusted_schema = OFF`).
  - Trust Score trend sparkline (last 20 scans) and baseline pinning.
  - Side-by-side scan diff showing `New`, `Fixed`, `Persisting` findings, score delta, and file-level SHA-256 manifest changes.
  - Prune old unpinned scans safely.
- **Rich Exports**
  - **Standalone CSP-clean HTML Audit Report** (escaped, zero `<script>`, exact SHA-256 style CSP).
  - **SARIF 2.1.0** (for GitHub Code Scanning / CI).
  - **Markdown PR Summary**.
  - **JSON**.
  - **Formula-safe CSV**.
- **Dual Themes & Keyboard Shortcuts**
  - Warm Charcoal-Obsidian Dark default + Alabaster Light via zero-FOUC `static/theme.js`.
  - `/` focus search · `Ctrl+Enter` run scan · `Escape` close modal.

## How to Use Properly (Simple Guide)

### Easiest Way (Windows — No Coding Needed)
1. Open [**Releases**](https://github.com/ayushagarwal-code/SkillGuard/releases/latest) and download **`SkillGuard-windows.exe`**.
2. Double-click it — it opens privately in your browser at `http://127.0.0.1:5068`.
3. Try **Safe Demo**, **Review Demo**, or **Malicious Demo** first to see how warnings look.

### Best Everyday Routine (3 Steps)
1. **Scan before you install:** Drop any `.zip`, folder, `SKILL.md`, script, or `mcp.json` into SkillGuard *before* adding it to your tools.
2. **Read the plain-English cards:** Check every **Critical / High** finding's *Why it matters* and *What to check* boxes — a low score means stop and inspect first.
3. **Suppress only verified false alarms:** Always add a short reason note; if that file changes later, SkillGuard automatically warns you again.

## Quick Start

```bash
python -m pip install -e .
skillguard serve
```

Then open `http://127.0.0.1:5068` (opens automatically unless `--no-browser` is passed).

On Windows, you can also double-click `StartSkillGuard.bat`.

### CLI Examples

```bash
# Scan a local folder or .zip archive
skillguard scan ./my-mcp-server --policy strict --min-score 80

# Load a fictional demo package and export SARIF 2.1.0
skillguard scan --demo malicious --format sarif --out audit.sarif.json

# Export a standalone CSP-clean HTML report
skillguard scan --demo review --format html --out report.html --save

# Export a Markdown PR summary
skillguard scan ./my-plugin --format md --fail-on high

# Opt-in SSRF-safe GitHub fetch (HTTPS-only, 15 MB cap)
skillguard scan --github owner/repo --format json --save

# List history and compare two scans
skillguard history
skillguard diff 1 2
```

## Mobile App (Android APK & Offline Web App)

SkillGuard ships with a **100% offline mobile app** inside [`mobile/`](mobile/) — available as both an installable **Android APK** (Capacitor `6.2.4`) and an **iPhone / Android PWA** powered by a pure-JavaScript static security engine with `localStorage` persistence and zero external dependencies.

![SkillGuard Mobile Dark Dashboard](docs/mobile-screenshot.png)

### Android APK (Zero Internet Permission)

1. Download `SkillGuard-android.apk` and `SkillGuard-android.apk.sha256` from [GitHub Releases](https://github.com/ayushagarwal-code/SkillGuard/releases).
2. Verify the SHA-256 checksum locally, then install the APK.
3. The CI build (`.github/workflows/android.yml`) explicitly removes `android.permission.INTERNET` with `tools:node="remove"`, verifies its absence via `aapt dump permissions`, and verifies release signatures via `apksigner verify --print-certs --verbose`.
4. Release APKs use a persistent **PKCS12 keystore** and monotonically increasing `versionCode` (`100000 + run_number`) so newer versions update in place without losing local scan history, suppressions, or custom rules.

> **Maintainers (Release Signing):** Configure `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` before pushing a `v*` tag. Tag builds fail closed if any signing secret is missing.

### Offline PWA (iPhone / Android / Desktop Browser)

1. Open the GitHub Pages deployment (`https://ayushagarwal-code.github.io/SkillGuard/`) once while online (`.github/workflows/pages.yml`).
2. **iPhone / iPad (Safari):** Tap **Share → Add to Home Screen**.
3. **Android (Chrome):** Tap the menu → **Install app**.
4. The same-origin cache-first service worker (`mobile/sw.js`) precaches every runtime asset so subsequent launches and `.zip` archive scans work completely offline.

## Security Architecture

- Loopback binding (`127.0.0.1:5068`) with strict `Host` header allowlist.
- CSRF tokens (`hmac.compare_digest`) + `Origin` validation on all mutating routes.
- Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'`), zero inline scripts, zero inline styles, zero `innerHTML`, zero external CDNs.
- SQLite `PRAGMA trusted_schema = OFF`, parameterized queries, `WAL` mode, and context-managed connections.
- Exported CSV neutralizes spreadsheet formulas (`=`, `+`, `-`, `@`, `\t`, `\r`).

See [SECURITY.md](SECURITY.md) for vulnerability reporting and threat model notes.

## Development & Tests

```bash
python -m compileall -q skillguard skillguard_launcher.py tests
python -B -W error::ResourceWarning -m unittest discover -s tests -v
```

## License

MIT — Copyright (c) 2026 ayushagarwal-code. See [LICENSE](LICENSE).
