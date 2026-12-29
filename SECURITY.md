# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Security Design Guarantees

SkillGuard is built to inspect untrusted packages safely without executing them:

1. **Zero Execution:** Scanned files, Markdown prompts, scripts, and JSON manifests are never imported, evaluated, compiled, or executed.
2. **Archive Hardening:** ZIP scans reject Zip Slip traversal (`..`, absolute paths, drive prefixes, null bytes), symbolic links, archives over `25 MB`, archives with over `1,000` entries, and compression ratios exceeding `100×`.
3. **Path Safety:** Folder scanning resolves paths with `os.path.realpath()`, rejects OS device paths, skips symlinks, and enforces scan-root containment.
4. **ReDoS Protection:** Custom regex rules are capped at 200 characters, disallow backreferences and nested quantifiers, bound explicit repetitions, and run against bounded line lengths.
5. **Local Web Hardening:** The web server binds to `127.0.0.1:5068` by default with a strict `Host` allowlist, CSRF tokens on all mutating routes, `Origin` checking, `HttpOnly`/`SameSite=Strict` session cookies, strict Content-Security-Policy (`default-src 'self'`), and DOM-safe rendering with zero `innerHTML`.
6. **Report Safety:** Standalone HTML exports escape all untrusted content, include zero `<script>` tags, and lock inline CSS with an exact SHA-256 CSP hash. CSV exports neutralize spreadsheet formula prefixes.
7. **Opt-In GitHub Fetcher:** Only available via explicit CLI `--github owner/repo`. Uses HTTPS-only requests to GitHub hosts, validates DNS resolution against non-public IPs on every redirect, caps redirects at 5, and caps downloads at `15 MB`.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories for `ayushagarwal-code/SkillGuard` rather than opening a public issue with exploit details. Include:

- Affected version and OS/Python version
- Minimal reproduction steps or sanitized test fixture
- Expected vs. actual behavior

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
