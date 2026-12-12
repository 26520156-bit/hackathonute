# TrustShield.ai — Full-Platform Interactive QA & Hardening Report (M4 — Thiên)

- **Branch:** `feat/m4-full-platform-qa-and-fixes` (branched cleanly from `origin/main` @ `6825da4`)
- **Audit Mode:** Live Unified Vercel Gateway (`api/_unified.cjs` with `VERCEL=1`, all 14 apps/services in-process) + **Real Headless `chrome.exe` CDP** at Desktop (`1280×800`) & Mobile (`390×844`) + Deep API Edge-Case Matrix + 8 Workspace Self-Test Suites.
- **Reproducible Harness:** `npx.cmd tsx security-qa/full-system-e2e-audit.ts`

---

## 1. Executive Scorecard

| Verification Gate | Result | Evidence |
|---|---|---|
| TypeScript Monorepo Typecheck (`npm.cmd run typecheck`) | **0 Errors** | Clean `tsc --noEmit` |
| Unified Production Bundle (`node api/_build.mjs`) | **PASS** | `api/_unified.cjs` (3,485.1 KB) |
| Owned Public JS Syntax (`node --check`) | **9 / 9 PASS** | 0 syntax errors |
| Live E2E API + Real Chrome CDP (`full-system-e2e-audit.ts`) | **32 / 32 PASS** | 0 JS exceptions, 0 CSP errors, 0 HTTP 5xx, 0px overflow |
| `demo-bank-host.html` Surgical `#btn-override` E2E | **5 / 5 PASS** | Real 15s countdown, Step-2 confirm, Tamper reject, QĐ 2345 ≥20tr C06 alert |
| 8 Owned Workspace Self-Test & Soak Suites | **1,990 / 1,990 PASS** | `bot-gateway` 250 · `pos` 257 · `academy` 256 · `sandbox` 277 · `mcp` 181 · `taxii` 306 · `legal` 279 · `soc` 184 |
| Peer Modules Audited (Read-Only) | **6 Modules** | 5 actionable findings documented below with exact file/line + fixes |

---

## 2. Live Real-Chrome (`chrome.exe` CDP) Matrix Across All Mounted UIs

| Module / App | Route Audited | Scope | Desktop 1280px Overflow | Mobile 390px Overflow | JS/CSP/5xx Errors | `trustshield-theme` Dark/Light Sync | Hardcoded `localhost` Links | Live Button/Form Clicks | Status |
|---|---|---|---:|---:|---:|:---:|---:|:---:|:---:|
| Merchant POS Shield | `/pos/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `4 / 4` | **PASS** |
| Security Academy | `/academy/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `3 / 3` | **PASS** |
| VN Legal Compliance Engine | `/legal/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `3 / 3` | **PASS** |
| Multi-Channel Bot Gateway | `/bot/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `2 / 2` | **PASS** |
| Enterprise Sandbox & ESA Map | `/sandbox/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `3 / 3` | **PASS** |
| Defensive SOC Ops Platform | `/soc/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `2 / 2` | **PASS** |
| MCP Security Gateway | `/mcp-ui/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `2 / 2` | **PASS** |
| Threat Intel Exchange TAXII | `/taxii-ui/?embed=1` | Owned (M4) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `3 / 3` | **PASS** |
| TrustGuard Bank Host SDK | `/sdk/demo-bank` | Surgical (`#btn-override`) | `0px` | N/A (Phone frame) | `0 / 0 / 0` | Read-Only | See §4 | `5 / 5` | **PASS** |
| Web Dashboard | `/` | Peer (Read-Only) | `0px` | `0px` | `0 / 0 / 0` | Parent Host | `0` (`landing.html` has 2) | `1 / 1` | Audited |
| Screen Guardian | `/guardian/?embed=1` | Peer (Read-Only) | `0px` | `0px` | `0 / 0 / 0` | Missing listener | `0` | `1 / 1` | Finding #3 |
| Live Voice & Job Guard | `/voice-job/?embed=1` | Peer (Read-Only) | `0px` | `0px` | `0 / 0 / 0` | `PASS` | `0` | `1 / 1` | Audited |
| AI Security Assistant | `/assistant/?embed=1` | Peer (Read-Only) | `0px` | `0px` | `0 / 0 / 0` | Missing listener | `0` | `1 / 1` | Finding #3 |
| Anti-Scam Mobile PWA | `/mobile` | Peer (Read-Only) | `0px` | `0px` | `0 / 0 / 0` | Missing listener | `0` | `1 / 1` | Finding #3 |

---

## 3. Bugs Hunted & Fixed Directly (8 Owned Modules + Surgical `demo-bank-host.html`)

### 3.1 Surgical Addendum — `services/anti-scam/sdk/demo-bank-host.html` (Dead `#btn-override` Button)
- **Bug Found:** After the 15-second cooling-off countdown reached `0s`, `#btn-override` ("Vẫn tiếp tục") unlocked visually (`disabled = false`) but had **zero `click` event listener** — clicking it did nothing.
- **Surgical Fix Applied** (strictly confined to `#btn-override` flow + Step-2 inline confirmation UI/CSS inside `#shield-overlay`; line 329 `apiBase` & theme untouched):
  1. Verifies `currentToken.signatureSha256 === TrustGuardSDK.sha256Hex(currentToken.canonicalPayload + "|" + SIGNING_KEY)` immediately on `#btn-override` click AND again on final confirmation.
  2. If the token was forged via `#btn-tamper`, Core Banking **immediately rejects** override with an inline red error banner (`#override-step2-error`) and writes `CORE_BANKING_OVERRIDE_REJECTED_TAMPERED_TOKEN` to `#live-log`.
  3. If valid, opens an inline **Step-2 confirmation panel** (`#override-step2`) with a mandatory self-liability checkbox (no native `window.alert`/`confirm`), displays an amber **QĐ 2345/QĐ-NHNN C06 biometric warning** whenever `amountVnd >= 20,000,000đ`, closes cleanly on confirm, and records a signed `USER_OVERRIDE_CONFIRMED` + `overrideAuditSha256` entry in `#live-log`.

### 3.2 `apps/bot-gateway/` (:4003)
1. **Short/Unaccented/Teencode Vietnamese Scam False Negatives (`src/backend-client.ts`, `src/adapters/telco-sms-guard.ts`):**
   - Previously missed `"đưa em mã otp"`, `"dua em ma otp"`, `"chuyển cho a 100tr"`, and `"c.o.n.g a.n"`.
   - Upgraded rule & teencode normalization (preserving money suffixes like `100tr`/`500k` from leet-digit corruption) -> **5/5 scam catch (0% FN)** while keeping `"chuyển chỗ ngồi"` and `"con chuyển mẹ 500k"` at **`ALLOW` (0/100, 0% FP)**.
2. **Vercel Unified Subpath Routing (`src/server.ts`, `public/bot-console.js`):**
   - Aliased singular `/webhook/*` -> `/webhooks/*` in `server.ts`, and resolved `/webhooks/*` & `/metrics` with `/bot` mount prefix in `bot-console.js` so all 4 Bot Console tabs work seamlessly under both `:4003` and Vercel `/bot/`.
3. **Real Browser CSP Violation (`public/index.html`):**
   - Removed external Google Fonts `<link>` tags that violated `OWASP_SECURITY_HEADERS` (`style-src 'self' 'unsafe-inline'`), bringing Chrome CSP errors to **0**.
4. **Mobile `390px` Overflow (`public/styles.css`):**
   - Fixed `+140px` horizontal overflow (`minmax(0, 1fr)`, `min-width: 0`, `overflow-wrap: anywhere`, wrapping `.tab-bar` and `min-height: 44px` buttons) -> **`0px` overflow**.
5. **Parent Theme Sync (`public/bot-console.js`):** Added `postMessage({ type: "trustshield-theme" })` listener targeting `document.body.dataset.theme`.

### 3.3 `services/vn-legal-compliance-engine/` (:4010)
1. **Negative / NaN Loss Amount Accepted (`src/server.ts`, `src/denunciation-builder.ts`):**
   - Previously silently clamped `-500000` or `NaN` to `0`. Now rejects with HTTP `400 INVALID_LOSS_AMOUNT`.
2. **Fake / Invalid VN Phone Detection (`src/denunciation-builder.ts`, `src/server.ts`, `public/index.html`, `public/app.js`):**
   - Added `inspectVietnamesePhoneQuality()` detecting sequential/fake numbers (`0123456789`, `0000000000`), obsolete 10-digit `01x` prefixes, and invalid VN mobile prefixes; returns masked `phoneWarnings[]` without storing raw PII, plus added `#denReporterPhone` input and prominent warning display in UI.
3. **Silent UI Error Swallow & Broken `/health` Path on Vercel (`public/app.js`, `public/index.html`):**
   - Replaced silent `if (!res.ok) return` with clear inline error feedback + double-click submit locks.
   - Fixed `fetch("/health")` -> `fetch(legalPrefix + "/health")` (previously showed `"undefined điều khoản"` under `/legal/`) and switched `/docs`, `/metrics` links to relative `docs`, `metrics`.
4. **Parent Theme Sync (`public/app.js`):** Added `trustshield-theme` `postMessage` listener targeting `document.documentElement`.

### 3.4 `apps/merchant-pos-shield/` (:4008)
1. **Hardcoded `http://localhost:4008` in Browser HTML (`public/index.html:308`, `public/pos-app.js`):**
   - Replaced static localhost snippet with dynamic `window.location.origin + "/widget/vietshield-widget.js"`, fixed `/docs` -> `docs`, and added `x-forwarded-proto` HTTPS detection in `src/server.ts` for `/widget/vietshield-widget.js`.
2. **Mobile `390px` Overflow (`public/styles.css`):**
   - Fixed `+159px` horizontal overflow on Standee & Counter tabs (`minmax(0, 1fr)`, `.card { min-width: 0 }`, `.result-panel { overflow-wrap: anywhere }`, wrapping `.tab-bar`) -> **`0px` overflow**.
3. **Double-Click Order Guard & Parent Theme Sync (`public/pos-app.js`):**
   - Added in-flight `state.creatingOrder` guard + client-side range validation and `trustshield-theme` `postMessage` sync.

### 3.5 `apps/security-academy/` (:4009)
1. **Certificate Edge-Case Validation (`src/certificate-notary.ts`):**
   - Rejects non-finite / negative / `>100` `scorePercent` with HTTP `400`; safely defaults whitespace-only `learnerName`; guards non-object `payloadOverride` on `/verify` from causing 500s.
2. **Relative `/docs` Link & Parent Theme Sync (`public/index.html`, `public/academy-app.js`):**
   - Updated `href="/docs"` -> `href="docs"` and added `trustshield-theme` `postMessage` sync.

### 3.6 `apps/enterprise-sandbox/` (:4005)
1. **Negative / NaN Bank Transfer Guard (`src/server.ts`):**
   - Rejects `amountVnd <= 0`, `NaN`, or negative split amounts with HTTP `400 INVALID_TRANSFER_AMOUNT`.
2. **Parent Theme Sync (`public/sandbox-app.js`):**
   - Added `trustshield-theme` `postMessage` listener and automatically triggers `window.__activateEsaWorldCoverMap()` so the ESA WorldCover 10m canvas updates cleanly on theme switch.

### 3.7 `security-qa/soc-ops-platform/` (:4004)
1. **Timing-Safe Admin Auth on Sensitive KMS Operations (`server.ts`):**
   - Added `enforceSocAdminAuth()` using `timingSafeStringEqual` (`options.adminToken` / `SOC_ADMIN_TOKEN`, `X-SOC-Admin-Token` or `Authorization: Bearer`) on `POST /api/soc/kms/rotate` and `POST /api/soc/kms/revoke`. Rejects missing/invalid admin tokens with `401 UNAUTHORIZED_ADMIN_TOKEN` and ingests an `ADMIN_TOKEN_REJECTED` SIEM alert (fully backward-compatible with existing `sre-marathon-test.ts`).
2. **SIEM Syslog / CEF / JSON Export Endpoint (`server.ts`):**
   - Added `GET /api/soc/siem/export?format=syslog|cef|json` exporting PII-redacted RFC 5424 Syslog, ArcSight CEF, and JSON event bundles.
3. **Parent Theme Sync (`public/app.js`):** Added `trustshield-theme` `postMessage` listener targeting `document.documentElement`.

### 3.8 `services/mcp-security-gateway/` (:4006)
1. **Mobile `390px` Overflow (`public/styles.css`):**
   - Fixed `+161px` horizontal overflow (`minmax(0, 1fr)`, `.panel { min-width: 0; max-width: 100% }`, `min-height: 44px` buttons) -> **`0px` overflow**.
2. **Relative `/metrics` Link & Parent Theme Sync (`public/index.html`, `public/app.js`):**
   - Updated `href="/metrics"` -> `href="metrics"` and added `trustshield-theme` `postMessage` sync.

### 3.9 `services/threat-intel-exchange/` (:4007)
1. **Query Limit Bounds Guard (`src/taxii-server.ts`):**
   - Clamped `limit` query param safely to `[1, 200]` on TAXII objects and indicators endpoints so negative/`NaN` limits never misbehave.
2. **Relative `/docs`, `/metrics` Links & Parent Theme Sync (`public/index.html`, `public/app.js`):**
   - Updated links to relative `docs` / `metrics` and added `trustshield-theme` `postMessage` sync.

---

## 4. Read-Only Audit Findings on Peer Modules (For Tech Lead Bảo / Quân / Nhân — NOT Modified)

1. **[CRITICAL] Missing plural `/webhooks/` route prefix in Unified Vercel Gateway — `api/_gateway.ts:599` (Owner: Nhân)**
   - **Verified Reproduction:** `POST /webhooks/telegram` on `api/_unified.cjs` (`VERCEL=1`) returns **`HTTP 404`**.
   - **Root Cause:** Line `599` checks `pathname.startsWith("/webhook/")` (singular), whereas `apps/bot-gateway` exposes `/webhooks/telegram`, `/webhooks/zalo`, `/webhooks/sms-telco`, `/webhooks/messenger`, `/webhooks/slack`, `/webhooks/discord` (plural).
   - **Recommended Fix:** Update `api/_gateway.ts:599` to:
     ```ts
     if (pathname.startsWith("/api/v1/bot") || pathname.startsWith("/api/bot/") || pathname.startsWith("/webhook/") || pathname.startsWith("/webhooks/")) {
     ```

2. **[MEDIUM] Benign family transfer message triggers False Positive (`48/100`) — `services/anti-scam` (`POST /api/v1/scam/analyze-message`, Owner: Quân)**
   - **Verified Reproduction:** `POST /api/v1/scam/analyze-message` with `{"text":"con chuyển mẹ 500k","channel":"ZALO"}` returns `riskScore: 48` (`MEDIUM / WARN`), whereas `"chuyển chỗ ngồi"` scores `0` and real scams `"đưa em mã otp"` (`90`) / `"chuyển cho a 100tr"` (`82`) score high.
   - **Recommended Fix:** In `services/anti-scam/src/engines/` (or message scorer), add a small-amount benign family transfer dampener when amount `< 2,000,000đ` with family kinship context (`mẹ/bố/ba/má/con`) and zero OTP/APK/link/authority threat signals.

3. **[MEDIUM] Missing `postMessage({ type: "trustshield-theme" })` listener in 4 embedded peer UIs (Owners: Quân & Nhân)**
   - **Affected Files:**
     - `apps/screen-guardian/public/` (mounted at `/guardian/?embed=1`)
     - `apps/ai-security-assistant/public/` (mounted at `/assistant/?embed=1`)
     - `services/anti-scam/mobile-pwa/index.html` (mounted at `/mobile`)
     - `services/anti-scam/sdk/demo-bank-host.html` (mounted at `/sdk/demo-bank`)
   - **Verified Impact:** Parent `apps/web-dashboard/public/unified-apps.js:11-18` broadcasts `{ type: "trustshield-theme", theme }`, which these 4 frames currently ignore.
   - **Recommended Fix:** Add a same-origin `window.addEventListener("message", ...)` listener setting `data-theme` to match each module's CSS dark-mode selector.

4. **[LOW] Hardcoded `http://localhost:4006` and `http://localhost:4004` links — `apps/web-dashboard/public/landing.html:892-893` (Owner: Quân)**
   - **Verified Lines:**
     - Line `892`: `<a href="http://localhost:4006" ...>MCP Firewall</a>`
     - Line `893`: `<a href="http://localhost:4004" ...>SOC &amp; Audit</a>`
   - **Note:** `api/_gateway.ts` rewrites these on Vercel, but standalone `:3000` exposes localhost ports. Recommend changing directly to `/mcp-ui/` and `/soc/`.

5. **[INFO] Verified Clean Peer Checks (Read-Only):**
   - `services/ai-defense` (`/api/v1/defense/inspect-prompt`): Handles empty strings, XSS `<script>`, and SQLi cleanly with `HTTP 200` (0 HTTP 5xx).
   - `apps/screen-guardian` (`/api/v1/guardian/screen/analyze-frame`): Properly enforces `HTTP 403` without explicit `ALLOW` consent.
   - `services/live-voice-job-guard` (`/voice-job/?embed=1`): `0px` desktop/mobile overflow, 0 errors, and already supports `trustshield-theme` sync (`PASS`).
