# MONOREPO SAST, SECRET LEAK & ReDoS SECURITY AUDIT REPORT

- **Generated At:** `2026-12-12T05:03:16.374Z`
- **Owner:** Máy 5 (Kha — Principal Offensive Security & DevSecOps)
- **Mode:** Read-Only Full Monorepo Scan (`contracts/`, `shared/`, `services/`, `apps/`, `security-qa/`)
- **SARIF Output:** `security-qa/reports/monorepo-sast.sarif` (GitHub Code Scanning SARIF 2.1.0)

## Executive Summary

| Metric | Value | Status |
| :--- | :---: | :---: |
| **Source Files Scanned** | **120** (`.ts`, `.js`, `.html`, `.json`, `.yml`) | COMPLETE |
| **RegExp Expressions Benchmarked (20KB Probe)** | **599** | COMPLETE |
| **Real Hardcoded Production Secrets** | **0** | PASS (0 LEAKS) |
| **ReDoS Backtracking Findings (>15ms on 20KB)** | **4** | ADVISORY LOGGED |
| **Production SAST Errors (non-fixture)** | **3** | ACTIONABLE |
| **Production SAST Warnings (non-fixture)** | **24** | REVIEW |
| **Test/Fixture Informational Notes** | **97** | INFO |

## Findings by Machine / Workspace

| Workspace | Production Errors | Production Warnings | Informational / Fixture Notes |
| :--- | :---: | :---: | :---: |
| `M2-ai-defense` | 0 | 1 | 16 |
| `M3-anti-scam` | 1 | 1 | 4 |
| `M4-web-dashboard` | 2 | 22 | 59 |
| `M5-security-qa` | 0 | 0 | 18 |

## 1. Empirical ReDoS Hunter Results (20KB Hostile String Benchmark)

| File | Line | 20KB Timing | Workspace | Detail |
| :--- | :---: | :---: | :--- | :--- |
| `apps/web-dashboard/src/bot-webhooks.ts` | L184 | **>60ms (TIMEOUT)** | `M4-web-dashboard` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe, unanchored polynomial prefix). |
| `apps/web-dashboard/src/phase4-client.ts` | L636 | **>60ms (TIMEOUT)** | `M4-web-dashboard` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe). |
| `services/anti-scam/src/engines/vision-receipt-forensics.ts` | L276 | **>60ms (TIMEOUT)** | `M3-anti-scam` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe). |
| `services/anti-scam/src/heavy-lab/bec-email-forensics.ts` | L120 | **>60ms (TIMEOUT)** | `M3-anti-scam` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe). |

## 2. Secret & Shannon Entropy (>4.5) Attestation

- **Real Production Secret Leaks:** **0** (Verified safe to push to public GitHub repository).
- **Synthetic Demo/Test Fixtures Identified:** 43 (fake keys/PII inside self-tests & red-team datasets).

## 3. Actionable Production SAST Findings (Errors & Warnings)

| Rule | Level | Workspace | Location | Message |
| :--- | :---: | :--- | :--- | :--- |
| `M5-REDOS-001` | **ERROR** | `M4-web-dashboard` | `apps/web-dashboard/src/bot-webhooks.ts:L184` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe, unanchored polynomial prefix). |
| `M5-REDOS-001` | **ERROR** | `M4-web-dashboard` | `apps/web-dashboard/src/phase4-client.ts:L636` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe). |
| `M5-REDOS-001` | **ERROR** | `M3-anti-scam` | `services/anti-scam/src/engines/vision-receipt-forensics.ts:L276` | ReDoS backtracking risk detected (>60ms VM timeout on 20KB probe). |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L141` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L144` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L148` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L174` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L414` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L683` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L825` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L827` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/bec-biometrics-ui.js:L119` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/ela-xray.js:L362` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/ela-xray.js:L364` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/ela-xray.js:L378` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/enterprise-suite-ui.js:L57` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/enterprise-suite-ui.js:L59` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/graph-visualizer.js:L198` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/honeypot-ui.js:L36` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/honeypot-ui.js:L55` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/nextgen-enterprise-ui.js:L129` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/nextgen-enterprise-ui.js:L137` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/nextgen-enterprise-ui.js:L145` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/pitch-tour.js:L100` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-003` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/src/server.ts:L120` | HTTP request `JSON.parse()` lacks explicit `typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)` guard — JSON literal `null` can trigger TypeError/500 or unhandled crash. |
| `M5-SINK-003` | **WARNING** | `M2-ai-defense` | `services/ai-defense/src/index.ts:L151` | HTTP request `JSON.parse()` lacks explicit `typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)` guard — JSON literal `null` can trigger TypeError/500 or unhandled crash. |
| `M5-SINK-003` | **WARNING** | `M3-anti-scam` | `services/anti-scam/src/index.ts:L117` | HTTP request `JSON.parse()` lacks explicit `typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)` guard — JSON literal `null` can trigger TypeError/500 or unhandled crash. |
