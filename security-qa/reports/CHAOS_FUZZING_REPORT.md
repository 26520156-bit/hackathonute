# CHAOS ENGINEERING & ADVERSARIAL FUZZING REPORT

- **Generated At:** `2026-12-12T04:53:01.631Z`
- **Owner:** Máy 5 (Kha — Offensive Security & DevSecOps)
- **Ephemeral Chaos Cluster:** M2 `127.0.0.1:4111` | M3 `127.0.0.1:4112` | M4 `127.0.0.1:3110`

## 1. Fuzzing Torture Summary (300+ Hostile Payloads)

| Metric | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Total Hostile Payloads Fired** | **338** | >= 300 | PASS |
| **Graceful Non-500 Responses** | **338/338** | 100% | PASS |
| **HTTP 500 Internal Server Errors** | **0** | 0 | PASS |
| **Server Crashes / Socket Resets** | **0** | 0 | PASS |
| **Post-Fuzz 3-Server Health Check** | **3/3 ONLINE (200 OK)** | 3/3 ONLINE | PASS |

### Breakdown by Hostile Payload Class

| Fuzzing Category | Payloads | Passed | HTTP 500 | Crashes | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `MALFORMED_JSON` | 90 | 90 | 0 | 0 | PASS |
| `PROTOTYPE_POLLUTION` | 90 | 90 | 0 | 0 | PASS |
| `XSS_INJECTION` | 30 | 30 | 0 | 0 | PASS |
| `NULL_BYTE_CONTROL` | 30 | 30 | 0 | 0 | PASS |
| `BROKEN_UNICODE_SURROGATE` | 18 | 18 | 0 | 0 | PASS |
| `TYPE_CONFUSION` | 18 | 18 | 0 | 0 | PASS |
| `OVERSIZED_500KB_PLUS` | 11 | 11 | 0 | 0 | PASS |
| `PATH_TRAVERSAL_PROBE` | 27 | 27 | 0 | 0 | PASS |
| `UNUSUAL_HTTP_METHOD` | 24 | 24 | 0 | 0 | PASS |

### Crash / HTTP 500 Defect Log

> ZERO CRASH VERIFIED — 0 lỗi HTTP 500 và 0 lần sập tiến trình trên toàn bộ 300+ payload fuzzing.

## 2. Chaos Engineering Failover Test ("Unplug Both Backends")

- **Action:** Actively killed M2 (`:4111`) and M3 (`:4112`) mid-flight -> confirmed dead (`true`).
- **Verification:** Fired 10 critical Enterprise SOC & Citizen Shield requests to M4 Web Dashboard (`:3110`).
- **Result:** **10/10 HTTP 200 OK** via Local Fallback Engine (**4.95 ms avg**, **0ms downtime**).

| M4 Gateway Endpoint (Backends DEAD) | HTTP | viaLiveService | Fallback Verdict | Latency | Result |
| :--- | :---: | :---: | :--- | :---: | :---: |
| `POST /api/defense/inspect-prompt` | 200 | `false` | `BLOCK` | 6.2 ms | PASS |
| `POST /api/defense/fact-check` | 200 | `false` | `VERIFIED_FALSE_SCAM` | 7.5 ms | PASS |
| `POST /api/defense/inspect-tool-call` | 200 | `false` | `BLOCK` | 6.2 ms | PASS |
| `POST /api/defense/deep-inspect` | 200 | `false` | `BLOCK` | 4.6 ms | PASS |
| `POST /api/defense/inspect-generated-code` | 200 | `false` | `BLOCK` | 5.7 ms | PASS |
| `POST /api/scam/analyze-message` | 200 | `false` | `BLOCK` | 3.6 ms | PASS |
| `POST /api/scam/analyze-url` | 200 | `false` | `DANGEROUS_PHISHING` | 3.3 ms | PASS |
| `POST /api/scam/inspect-vietqr` | 200 | `false` | `BLOCK` | 5.7 ms | PASS |
| `POST /api/scam/analyze-email` | 200 | `false` | `BLOCK` | 3.9 ms | PASS |
| `POST /api/scam/intel/risk-fusion` | 200 | `false` | `HOLD_GUARDIAN` | 2.8 ms | PASS |

## 3. Isolated Zero-Day DoS Advisories Discovered (Read-Only Audit)

> Executed in isolation after failover verification to surface real DoS bugs in M2/M3/M4 without modifying files outside `/security-qa/`:

| Advisory ID | Severity | Target | Endpoint | Attack Vector | Observed Behavior | Recommended Fix |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| ADV-M2-01 | **CRITICAL** | `M2-AI-DEFENSE` | `POST /api/v1/defense/inspect-prompt` | JSON literal `null` request body | HTTP 0: Process crashed (unhandled TypeError on null): read ECONNRESET | Reject non-object JSON (null/array/primitive) with 400 in readJsonBody() and add top-level try/catch in createAiDefenseServer(). |
| ADV-M3-01 | **MEDIUM** | `M3-ANTI-SCAM` | `POST /api/v1/scam/analyze-message` | JSON literal `null` request body | HTTP 500: Returns HTTP 500 instead of 400 Bad Request | Reject non-object JSON in parseJsonBody() with 400 INVALID_JSON (same guard already implemented in intel-hub/index.ts). |
| ADV-M4-01 | **MEDIUM** | `M4-WEB-DASHBOARD` | `POST /api/defense/inspect-prompt` | JSON literal `null` request body | HTTP 500: Returns HTTP 500 instead of 400 Bad Request | Reject non-object JSON in readJsonBody() (apps/web-dashboard/src/server.ts) with 400. |
| ADV-M4-02 | **HIGH** | `M4-WEB-DASHBOARD` | `POST /api/webhooks/telegram` | 520KB non-dotted alphanumeric string (Polynomial ReDoS probe) | HTTP 0: Event-loop blocked >2.5s (HTTP timeout (2500ms)) due to O(N^2) backtracking in bot-webhooks.ts:184 | Cap webhook text length (e.g. 16KB) and anchor/bound domain regex `[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+` in apps/web-dashboard/src/bot-webhooks.ts:184. |
