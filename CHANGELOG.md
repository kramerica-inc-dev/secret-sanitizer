# Changelog

## [Unreleased]

### Added
- **Device pairing** (`devices.js`, `devices-cli.js`). The auth gateway guards only `/koppel`; there the app trusts `Remote-User` from a configured proxy and sets a long-lived device cookie (`ss_device`: HttpOnly, Secure, SameSite=Lax, 400 days, sliding, expires after 180 days unused). Only the SHA-256 of the token is stored, in its own SQLite file (`SANITIZER_DEVICES_DB`). Requests arriving via `SANITIZER_TRUSTED_PROXIES` without a valid cookie get 401 on `/api/*` and a 303 to `/niet-gekoppeld` for pages; `/health` stays public. Direct calls on the internal address are not gated, so machine clients keep working unchanged. Revoke via `node devices-cli.js revoke <id>`.
- Write requests with a foreign `Origin` are refused with 403 (`SANITIZER_ALLOWED_ORIGINS` for extra origins).
- `npm test` (Node test runner) covering pairing, cookie attributes, sliding refresh, expiry, revoke, Origin checks and the direct ingest path.

### Changed
- `PORT` and `HOST` are read from the environment (defaults 3100 and 0.0.0.0).
- `Referrer-Policy: same-origin` instead of Helmet's `no-referrer`, so a form POST to `/koppel` carries a real `Origin`.
- Web UI redirects to `/niet-gekoppeld` when the API answers 401.
- New dependency: `better-sqlite3`.

## [1.2.0] — 2026-07-04: Betterleaks migration + engine version dashboard

### Changed
- **Replaced Gitleaks with Betterleaks** as the Layer 1 secret scanner. Betterleaks is the spiritual successor to Gitleaks, built by the original Gitleaks author (Zach Rice) and sponsored by Aikido. Drop-in replacement: existing `.gitleaks.toml` config works unchanged (filename retained for backwards compatibility — Betterleaks reads it natively per its config-precedence rules).
- `server.js`: `scanWithGitleaks` → `scanWithBetterleaks`. CLI invocation switched from `gitleaks detect --source <file> --no-git` to `betterleaks dir <file>`. Subcommand changes; `--config`, `--report-format json`, `--report-path`, `--exit-code` flags carry over identically. JSON output schema (`RuleID`, `Secret`, `Description`) unchanged — verified against fixture.
- Pipeline `source` label, prio map, redaction-tag dispatch, `/health` endpoint, and `layers.*` key all renamed `gitleaks` → `betterleaks`.
- `install-lxc.sh`: `GITLEAKS_VERSION="8.22.1"` → `BETTERLEAKS_VERSION="1.6.1"` (latest at time of writing). Tarball download URL switched to `github.com/betterleaks/betterleaks/releases/download/v<V>/betterleaks_<V>_linux_x64.tar.gz` (same tar layout: binary in root). Presidio/Deduce remain unpinned in the pip install, so they already track the latest release at install time.
- `package.json` / health-endpoint version → `1.2.0`.
- `pii_service.py` `/health` now reports the **real installed** `presidio` and `deduce` versions via `importlib.metadata` (was a hardcoded `"deduce": "3.x"`), so the version dashboard can compare them.
- Frontend `public/index.html`: leftover `gitleaks` references cleaned up (layer-badge/finding-src CSS classes, `layerNames` map, depth-selector tooltip, placeholder) → `betterleaks`, completing the migration in the UI.

### Added
- **Engine version dashboard** — a "⚙️ Versions" button in the header opens a modal that shows each scan engine's **installed** version next to the **latest upstream** release, with a ⚠️ trigger (dot on the button + per-row badge) when an update is available. New `GET /api/versions` endpoint aggregates installed versions (Betterleaks via `betterleaks version`, Presidio/Deduce via the PII service `/health`) and latest versions (Betterleaks from GitHub releases, Presidio/Deduce from PyPI — each engine compared against the registry it is actually installed from). Latest-version lookups are cached server-side (6h on success, 15m backoff when offline) and fail gracefully, so scanning stays fully local and unaffected. Only public release metadata is fetched — no user content ever leaves the server (documented in the Privacy modal).
- `--validation=false` flag on every Betterleaks invocation as defense-in-depth. Betterleaks' live-validation feature (`--validation`) fires HTTP requests to provider APIs to check whether detected secrets are still active — unacceptable for a sanitizer whose entire purpose is to keep secrets on the LXC. Validation is **off by default** (verified against the Betterleaks v1.3.1 binary and `docs/config.md`: "By default, validation is disabled"), so this flag is a deliberate no-op that guarantees the behaviour survives any future change to that default. Confirmed the binary accepts `--validation=false` without error, so Layer 1 scanning is unaffected.
- `--no-banner` flag for cleaner journald logs.

### Why
- Gitleaks repo control was transferred away from its original author; Betterleaks is the actively-maintained continuation. Faster (parallelised git scanning, BPE token-efficiency vs entropy-only), pure-Go (no CGO/Hyperscan), and built with AI-agent workflows in mind. Recall on the CredData benchmark: 98.6% (Betterleaks) vs 70.4% (Gitleaks entropy-based).

### Migration notes
- `.gitleaks.toml` filename retained — no config-rename required, no churn for users. Betterleaks config-precedence rule 4 picks it up automatically.
- Custom rules (8 rules in the existing config) verified against Betterleaks: all 4 sampled in the fixture (basic-auth, plaintext-credential, unquoted-credential, high-entropy-json) fire correctly with identical match offsets.

## [1.1.0] — 2026-02-18: Security Hardening, Cross-Reference & Privacy Audit

### Added

**Cross-reference feedbackloop (Deep mode)**
- New `/api/cross-reference` endpoint in Python PII service
- Two-pass algorithm: value propagation (find detected values elsewhere in text) + email-to-name extraction (derive person names from email local parts)
- Non-overlapping enforcement: cross-reference findings skip already-covered spans
- Integrated into scan pipeline as fourth step in Deep mode (Gitleaks → Presidio → Deduce → cross-reference)
- Skip-word and tussenvoegsel filtering to prevent false positives from common Dutch words
- Cross-reference findings tagged with `source: "cross-reference"` and include `reason` field (value-propagation / email-extraction)

**Security hardening**
- Console output sanitization: PII patterns (BSN, IBAN, phone numbers, postcodes) automatically filtered from all console.log/error/warn output
- Audit logging: metadata-only logging (timestamp, scan depth, findings count, file type/size, duration) — never logs content
- Memory wipe: temp files and uploaded files overwritten with zeros (Buffer.fill(0)) before deletion
- Health endpoint now includes `version: "1.1.0"` and `hardening` status object

**Privacy**
- Privacy notice modal in frontend UI explaining data minimization approach
- Privacy link (🔒) in status bar
- Modal covers: local processing, no storage, memory wipe, console filtering, audit logging, scan history (localStorage), security measures

**Privacy audit fixes**
- Flask-limiter rate limiting (30/min) on all PII service endpoints; health endpoint exempt
- Entities parameter validation — unknown entity types silently filtered against known list, falls back to defaults
- Cross-reference input validation — type checks on findings objects (requires `text` as string, `start`/`end` as integers)
- Debug mode — `debug: true` in API request body preserves original PII text in findings response; disabled by default
- Findings response stripped of PII — `text` field removed from findings unless debug mode is enabled
- History no longer stores original input — only metadata and sanitized output saved to localStorage
- PII service error messages — generic "Analysis failed" responses; only exception type name logged, never details or PII

**Frontend**
- Cross-reference layer badge (purple) in layer badges panel
- Findings panel shows `x-ref` source tag with reason indicator (propagated / from email)
- Findings panel shows only source + entity type (no original PII text)
- Deep mode label updated to mention cross-reference
- Version shown in privacy modal
- Scan history off by default — toggle switch in history drawer to enable (stored in localStorage)
- Restore from history clears input panel instead of restoring original text

### Changed
- `server.js`: version in health endpoint, console sanitization active on startup, audit entries on every scan, debug flag support, PII stripping from findings
- `pii_service.py`: new `/api/cross-reference` endpoint, rate limiting, input validation, generic error messages
- `package.json`: version bumped to 1.1.0

### Dependencies added
- `flask-limiter` (pip) — rate limiting for Flask PII service

### Infrastructure hardening (deployment steps)
These are applied at the OS level during deployment, not in the application code:
- `systemd-tmpfiles`: auto-cleanup of temp files older than 5 minutes
- Core dumps disabled (`kernel.core_pattern=/dev/null`, systemd coredump off)
- Journal log retention limited to 48 hours / 50MB

---

## [1.0.0] — 2026-02-13: Initial Release

### Features
- Three-layer scan pipeline: Gitleaks (credentials) → Presidio (structured PII) → Deduce (Dutch names/orgs)
- Scan depth selector: Quick (Gitleaks only) / Standard (+ Presidio) / Deep (+ Deduce)
- File upload with drag & drop: text files + PDF (.pdf) + Word (.docx) with automatic text extraction
- PDF extraction via pdftotext (poppler-utils), Word extraction via mammoth
- Custom Gitleaks configuration with 8 rules extending defaults, optimized for n8n workflow patterns
- Microsoft Presidio with Dutch spaCy NLP model (nl_core_news_lg) and custom recognizers (BSN with elfproef, KvK, Dutch phone numbers)
- Deduce 3.x for Dutch-specific de-identification
- Findings merge algorithm with deduplication, score-based priority, and offset-based redaction
- Dark theme web UI with two-panel layout, layer badges, scrollable findings panel
- Scan history with localStorage (24h TTL, max 50 items)
- 50MB file size limit
- Express server with Helmet security headers and rate limiting
- Python Flask microservice for PII detection
- Systemd services for both Node.js and Python components
- Proxmox LXC installer script for one-command deployment
- Health endpoint reporting all component versions and status
