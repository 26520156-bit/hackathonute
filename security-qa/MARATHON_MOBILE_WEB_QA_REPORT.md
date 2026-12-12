# TrustShield.ai — Marathon Mobile UX (iPhone Shield Fix) & Citizen/SME Web QA Report

- **Owner:** M4 (Thiên — Antigravity Pro)
- **Branch:** `feat/m4-antigravity-iphone-shield-pos-academy-legal-marathon` (branched from `origin/main` @ `20ff357`)
- **Territory Compliance:** 100% confined to exclusive scope (`pii-shield.js`, `user-guide.js`, `mobile-qa-audit.ts`, `mobile-app/`, `apps/merchant-pos-shield/`, `apps/security-academy/`, `services/vn-legal-compliance-engine/`, `security-qa/full-system-e2e-audit.ts`, `security-qa/MARATHON_MOBILE_WEB_QA_REPORT.md`). Zero peer/Claude Pro files modified.

---

## 1. Executive Test Gate Scorecard (100% PASS)

| Gate | Command | Score | Highlights |
|---|---|---:|---|
| TypeScript Monorepo | `npm.cmd run typecheck` | **0 errors** | Clean `tsc --noEmit` |
| JS Syntax Check | `node --check` (all modified `.js`) | **0 errors** | `pii-shield.js`, `user-guide.js`, `pos-app.js`, `academy-app.js`, `legal/app.js` |
| Web Dashboard Self-Test | `npm.cmd --workspace=@hackathon/web-dashboard run test` | **106 / 106 PASS** | 0 broken HTML-IDs, 26/26 JS bundles 200 OK |
| Multi-Viewport Mobile + iPhone `#piiShield` Audit | `npx.cmd tsx apps/web-dashboard/src/mobile-qa-audit.ts` | **92 / 92 PASS** | `360x800`, `375x667` (iPhone SE), `390x844` (iPhone 15), `430x932` (Pro Max), `1280x800` |
| Merchant POS Shield Self-Test | `npm.cmd --workspace=@hackathon/merchant-pos-shield run test` | **257 / 257 PASS** | 2,500-req soak · 805 req/s · 5xx=0 |
| Security Academy Self-Test | `npm.cmd --workspace=@hackathon/security-academy run test` | **256 / 256 PASS** | 2,500-req soak · 2,215 req/s · 5xx=0 |
| VN Legal Engine Self-Test | `npm.cmd --workspace=@hackathon/vn-legal-compliance-engine run test` | **281 / 281 PASS** | 2,500-req soak · 1,602 req/s · 5xx=0 |
| Unified E2E + Real Chrome + 1,000-Req Soak | `node api/_build.mjs` + `npx.cmd tsx security-qa/full-system-e2e-audit.ts` | **37 / 37 PASS** | 1,000/1,000 soak @ **1,509 req/s** (P95 `48.5ms`, 5xx=0) · 0px overflow · 0 `undefined`/`NaN` |

---

## 2. Priority #1 Fix — iPhone `#piiShield` Cut-Off Bug (Screenshot #2) & `#userGuide`

### Root Cause Confirmed
- On iOS Safari, `dialog#piiShield.guide.shield` inherited `height: fit-content; margin: auto 0 0;` inside the top-layer dialog, causing the lower half of the dialog (including `#btnPiiAllow` and `#btnPiiDeny`) to drop below the iPhone viewport while the mobile sidebar remained open behind it.

### Fixes Implemented (Zero Edits to `styles.css` or `index.html`)
1. **`apps/web-dashboard/public/pii-shield.js`:**
   - Auto-closes the mobile sidebar (`document.body.dataset.nav = "closed"`, `aria-expanded="false"` on `#btnOpenNav` and `#btnMobileNavAll`) on `#btnPiiShield` click and every `show(step)` transition.
   - Injects CSP-safe mobile layout rules (`style[data-pii-shield-fix]` for `@media (max-width: 900px)`) overriding `margin: auto 0 0; height: fit-content;` with bottom-anchored `position: fixed; inset: auto 0 0 0; width: 100vw; max-height: var(--pii-vv-max-h); display: flex; flex-direction: column; overflow: hidden;` plus scrollable `.guide-body` (`-webkit-overflow-scrolling: touch`, safe-area bottom padding) and sticky bottom `.actions` (`>= 44px` buttons) so `ALLOW`, `DENY`, and PIN submit buttons are always visible and tappable.
   - Adapts dynamically to `window.visualViewport` resize/scroll & `orientationchange` so the iOS virtual keyboard never obscures PIN inputs or confirmation buttons.
   - Added **Enter** key submit on `#piiPin` and all inputs in `#formPiiProfile` (create/recover PIN) with double-submit locks and backdrop click-to-close.
2. **`apps/web-dashboard/public/user-guide.js`:**
   - Auto-closes mobile sidebar on open, injects mobile safe-area + `visualViewport` anchoring (`style[data-user-guide-fix]`) for `#userGuide`.
   - Added **Enter** key navigation in `#guideSearch` (opens first matching feature & closes modal) and `#navSearch` (auto-closes mobile sidebar), plus added `"pos"` search keyword to `pos-shield`.

### Live Headless Chrome Viewport Bounds Verification (`mobile-qa-audit.ts` & `full-system-e2e-audit.ts`)

| Viewport | Sidebar Closed | `#piiShield` Rect (`top..bottom / vh`) | `#btnPiiAllow` Rect | `#btnPiiDeny` Rect | ALLOW & DENY Clicks | `#userGuide` Rect + Enter |
|---|:---:|---|---|---|---|---|
| `360×800` (Android Compact) | `true` | `234..800 / 800` | `705..768` | `715..759` | **PASS** (`on` → `off`) | `20..800 / 800` + **PASS** |
| `375×667` (iPhone SE) | `true` | `101..667 / 667` | `572..635` | `582..626` | **PASS** (`on` → `off`) | `20..667 / 667` + **PASS** |
| `390×844` (iPhone 15) | `true` | `278..844 / 844` | `749..812` | `759..803` | **PASS** (`on` → `off`) | `20..844 / 844` + **PASS** |
| `430×932` (iPhone Pro Max) | `true` | `435..932 / 932` | `856..900` | `856..900` | **PASS** (`on` → `off`) | `20..932 / 932` + **PASS** |

---

## 3. Citizen/SME App Upgrades & Native Kit Hardening

1. **`apps/merchant-pos-shield/` (:4008):**
   - Wired **Enter** key submit across all inputs (`#orderItemsInput`, `#orderAmountInput`, `#rcpOrderCodeInput`, `#rcpBankRefInput`, Standee fields) and `#stScanPayload` textarea (Shift+Enter inserts newline).
   - Wrapped all 5 IPN/fraud simulators, receipt verifier, and standee actions in `withButtonLock()` (`try/catch/finally`) + safe numeric/string fallbacks (0 stuck spinners, 0 `undefined`/`NaN`).
   - Verified `0px` horizontal overflow across `360 / 375 / 390 / 430 / 1280px` and `4/4` live interactive checks (including Enter key order creation).
2. **`apps/security-academy/` (:4009):**
   - Wired **Enter** key on `#scenarioSearchInput` (auto-opens first match), `#learnerNameInput`, Coach DLP/Scam textareas, campaign form, and Ed25519 certificate issue/verify inputs.
   - Added `withLock()` + `try/catch/finally` + safe fallbacks across Coach and Certificate workflows; tightened `@media (max-width: 980px)` (`minmax(0, 1fr)`, `min-height: 44px`, `16px` inputs, `overflow-wrap: anywhere`).
   - Verified 60 scenarios, Senior Mode, Ed25519 tamper rejection, `0px` overflow across `360 / 375 / 390 / 430 / 1280px`, and `0` `undefined`/`NaN`.
3. **`services/vn-legal-compliance-engine/` (:4010):**
   - Added 1-click **Copy A05 Dossier (`#btnCopyCurrentDossier`)** and **Download JSON (`#btnDownloadCurrentDossier`)** buttons next to Ed25519 Verify & Print HTML.
   - Wired **Enter** key across `#kbSearchInput`, `#auditTextInput`, `#xferSubjectsInput`, `#denNarrative`, and all A05 denunciation inputs; fixed `<form id="denunciationForm" novalidate>` + `step="1000"` so non-100k amounts (e.g. `12.550.000đ`) work seamlessly and negative/missing inputs always show clean inline Vietnamese errors instead of silent browser constraint blocking.
   - Fixed mobile `<= 640px` `.btn-sm` height override (`>= 44px`), `#kbSearchInput` full-width fit, and `0px` overflow across `360 / 375 / 390 / 430 / 1280px`.
4. **`mobile-app/` (Capacitor 6 & Bubblewrap TWA):**
   - Synced `capacitor.config.ts`, `package.json`, and `BUILD_ANDROID_IOS_GUIDE.md` with `https://hackathonute.vercel.app`, added `POST_NOTIFICATIONS` & `VIBRATE` Android permissions, `services.terrascope.be` / ESA S3 navigation allowlist, iOS `preferredContentMode: "mobile"`, and `@capacitor/keyboard` (`resize: "body"`) + `@capacitor/local-notifications`.

---

## 4. Non-Blocking Read-Only Observations (Outside Write Scope — For Tech Lead Bảo)

- `services/anti-scam`: `POST /api/v1/scam/analyze-message` scores benign `"con chuyển mẹ 500k"` at `48/100` (medium false positive).
- `apps/enterprise-sandbox` & `security-qa/soc-ops-platform`: Clean `0px` at `390×844` (iPhone 15), minor micro-overflow (`+9px` on `#geoLayerSelect`, `+13px` on `.section-card`) only at narrow `360×800` Android Compact.
- `apps/screen-guardian`, `apps/ai-security-assistant`: Still missing `postMessage({ type: "trustshield-theme" })` listener when embedded in parent dashboard.
