# MONOREPO SAST, SECRET LEAK & ReDoS SECURITY AUDIT REPORT

- **Generated At:** `2026-12-12T06:02:46.401Z`
- **Owner:** Máy 5 (Kha — Principal Offensive Security & DevSecOps)
- **Mode:** Read-Only Full Monorepo Scan (`contracts/`, `shared/`, `services/`, `apps/`, `security-qa/`)
- **SARIF Output:** `security-qa/reports/monorepo-sast.sarif` (GitHub Code Scanning SARIF 2.1.0)

## Executive Summary

| Metric | Value | Status |
| :--- | :---: | :---: |
| **Source Files Scanned** | **148** (`.ts`, `.js`, `.html`, `.json`, `.yml`) | COMPLETE |
| **RegExp Expressions Benchmarked (20KB Probe)** | **747** | COMPLETE |
| **Real Hardcoded Production Secrets** | **0** | PASS (0 LEAKS) |
| **ReDoS Backtracking Findings (>15ms on 20KB)** | **0** | PASS |
| **Production SAST Errors (non-fixture)** | **0** | PASS |
| **Production SAST Warnings (non-fixture)** | **35** | REVIEW |
| **Test/Fixture Informational Notes** | **111** | INFO |

## Findings by Machine / Workspace

| Workspace | Production Errors | Production Warnings | Informational / Fixture Notes |
| :--- | :---: | :---: | :---: |
| `M2-ai-defense` | 0 | 3 | 16 |
| `M3-anti-scam` | 0 | 5 | 6 |
| `M4-web-dashboard` | 0 | 27 | 71 |
| `M5-security-qa` | 0 | 0 | 18 |

## 1. Empirical ReDoS Hunter Results (20KB Hostile String Benchmark)

> Không phát hiện RegExp nào vượt ngưỡng >15ms trên chuỗi độc 20KB.

## 2. Secret & Shannon Entropy (>4.5) Attestation

- **Real Production Secret Leaks:** **0** (Verified safe to push to public GitHub repository).
- **Synthetic Demo/Test Fixtures Identified:** 44 (fake keys/PII inside self-tests & red-team datasets).

## 3. Actionable Production SAST Findings (Errors & Warnings)

| Rule | Level | Workspace | Location | Message |
| :--- | :---: | :--- | :--- | :--- |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L143` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L146` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L150` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L176` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L416` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L685` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L827` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/app.js:L829` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/bec-biometrics-ui.js:L119` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/crypto-visual-lab.js:L116` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/crypto-visual-lab.js:L169` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/crypto-visual-lab.js:L246` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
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
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/omega-citizen-ui.js:L62` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/pitch-tour.js:L100` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/warroom-canvas.js:L107` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M4-web-dashboard` | `apps/web-dashboard/public/warroom-canvas.js:L116` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M2-ai-defense` | `services/ai-defense/omega-enterprise/openapi-portal.ts:L546` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M2-ai-defense` | `services/ai-defense/omega-enterprise/openapi-portal.ts:L553` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M2-ai-defense` | `services/ai-defense/omega-enterprise/openapi-portal.ts:L560` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M3-anti-scam` | `services/anti-scam/mobile-pwa/app.js:L116` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M3-anti-scam` | `services/anti-scam/mobile-pwa/app.js:L223` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M3-anti-scam` | `services/anti-scam/mobile-pwa/app.js:L376` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M3-anti-scam` | `services/anti-scam/mobile-pwa/app.js:L431` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
| `M5-SINK-002` | **WARNING** | `M3-anti-scam` | `services/anti-scam/mobile-pwa/app.js:L434` | DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby. |
