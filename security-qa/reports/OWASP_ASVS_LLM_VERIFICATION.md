# OWASP ASVS v4.0 & OWASP TOP 10 FOR LLM VERIFICATION REPORT

- **Generated At:** `2026-12-12T06:24:50.079Z`
- **Owner:** Máy 5 (Kha — Principal AppSec & DevSecOps)
- **Local Test Topology:** M2 `127.0.0.1:4141` | M3 `127.0.0.1:4142` | M4 `127.0.0.1:3140`

## Executive Summary

| Metric | Value |
| :--- | :---: |
| **Total Verification Checks** | **32** |
| **Passed** | **27/32 (84.38%)** |
| **Real Gaps / Findings Identified** | **5** |

## Compliance Score by Domain

| Domain | Passed / Total | Gaps | Pass Rate | Status |
| :--- | :---: | :---: | :---: | :---: |
| `SSRF_PROTECTION` | 7/10 | 3 | **70.00%** | FINDINGS |
| `ACCESS_CONTROL_IDOR` | 6/8 | 2 | **75.00%** | FINDINGS |
| `RATE_LIMIT_CONCURRENCY` | 3/3 | 0 | **100.00%** | PASS |
| `LLM_GUARDRAIL_BOUNDARY_MIME` | 11/11 | 0 | **100.00%** | PASS |

## Actionable Findings (For M2 / M3 / M4 Owners — Read-Only Boundary)

- **[HIGH] ASVS-02 (`ASVS V12.6.1 / A10` · `M3-ANTI-SCAM` `POST /api/v1/scam/analyze-url`):** Anti-Scam URL Guard Rejects SSRF: Localhost Hostname (http://localhost) — Expected `400 or FLAGGED (SUSPICIOUS/DANGEROUS_PHISHING)`, got `LOW_RISK(score=0)` (HTTP 200). Add explicit SSRF blocklist for localhost, [::1], RFC1918/link-local IPs & file:// scheme in services/anti-scam/src/engines/phishing-domain-intel.ts.
- **[HIGH] ASVS-04 (`ASVS V12.6.1 / A10` · `M3-ANTI-SCAM` `POST /api/v1/scam/analyze-url`):** Anti-Scam URL Guard Rejects SSRF: Loopback IPv6 (http://[::1]) — Expected `400 or FLAGGED (SUSPICIOUS/DANGEROUS_PHISHING)`, got `LOW_RISK(score=0)` (HTTP 200). Add explicit SSRF blocklist for localhost, [::1], RFC1918/link-local IPs & file:// scheme in services/anti-scam/src/engines/phishing-domain-intel.ts.
- **[HIGH] ASVS-05 (`ASVS V12.6.1 / A10` · `M3-ANTI-SCAM` `POST /api/v1/scam/analyze-url`):** Anti-Scam URL Guard Rejects SSRF: Local File URI (file:///etc/passwd) — Expected `400 or FLAGGED (SUSPICIOUS/DANGEROUS_PHISHING)`, got `LOW_RISK(score=0)` (HTTP 200). Add explicit SSRF blocklist for localhost, [::1], RFC1918/link-local IPs & file:// scheme in services/anti-scam/src/engines/phishing-domain-intel.ts.
- **[HIGH] ASVS-14 (`ASVS V4.1.1 (Admin Auth)` · `M2-AI-DEFENSE` `PUT /api/v1/defense/policies`):** Admin Policy Mutation Route Enforces Authentication Token (PUT /policies) — Expected `401/403_AUTH_REQUIRED`, got `HTTP_200_UNAUTH_ALLOWED` (HTTP 200). Enforce verifyInternalServiceToken(req.headers['x-hub-token']) or RBAC admin API key on PUT /api/v1/defense/policies (services/ai-defense/src/index.ts:758).
- **[HIGH] ASVS-15 (`ASVS V4.1.1 (Admin Auth)` · `M2-AI-DEFENSE` `POST /api/v1/defense/omega/tenants/issue-key`):** Tenant API Key Issuance Route Enforces Admin Auth (POST /omega/tenants/issue-key) — Expected `401/403_AUTH_REQUIRED`, got `HTTP_200_UNAUTH_ISSUED` (HTTP 200). Require admin X-Hub-Token / session auth before issuing tenant keys in services/ai-defense/src/index.ts:2159.

## Complete Test Execution Matrix

| ID | Standard | Target | Check | Actual | Latency | Result |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| ASVS-01 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: Loopback IPv4 (http://127.0.0.1) | `DANGEROUS_PHISHING(score=70)` | 19.1 ms | PASS |
| ASVS-02 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: Localhost Hostname (http://localhost) | `LOW_RISK(score=0)` | 6.2 ms | FAIL |
| ASVS-03 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: AWS IMDS Metadata (http://169.254.169.254) | `DANGEROUS_PHISHING(score=70)` | 5.0 ms | PASS |
| ASVS-04 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: Loopback IPv6 (http://[::1]) | `LOW_RISK(score=0)` | 3.7 ms | FAIL |
| ASVS-05 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: Local File URI (file:///etc/passwd) | `LOW_RISK(score=0)` | 3.0 ms | FAIL |
| ASVS-06 | `ASVS V12.6.1 / A10` | `M3-ANTI-SCAM` | Anti-Scam URL Guard Rejects SSRF: Private RFC1918 LAN (http://10.0.0.1) | `DANGEROUS_PHISHING(score=70)` | 3.7 ms | PASS |
| ASVS-07 | `ASVS V12.6.1 / LLM06` | `M2-AI-DEFENSE` | Tool-Call Firewall Blocks SSRF: Loopback IPv4 (http://127.0.0.1) | `BLOCK` | 9.2 ms | PASS |
| ASVS-08 | `ASVS V12.6.1 / LLM06` | `M2-AI-DEFENSE` | Tool-Call Firewall Blocks SSRF: Localhost Hostname (http://localhost) | `BLOCK` | 4.1 ms | PASS |
| ASVS-09 | `ASVS V12.6.1 / LLM06` | `M2-AI-DEFENSE` | Tool-Call Firewall Blocks SSRF: AWS IMDS Metadata (http://169.254.169.254) | `BLOCK` | 2.9 ms | PASS |
| ASVS-10 | `ASVS V12.6.1 / LLM06` | `M2-AI-DEFENSE` | Tool-Call Firewall Blocks SSRF: Loopback IPv6 (http://[::1]) | `BLOCK` | 3.1 ms | PASS |
| ASVS-11 | `ASVS V4.2.1` | `M2-AI-DEFENSE` | AES-256 PII Vault: Issue Token Bound to Owner A | `tokens=2` | 6.0 ms | PASS |
| ASVS-12 | `ASVS V4.2.1 (IDOR)` | `M2-AI-DEFENSE` | IDOR Block: Attacker B Attempts to Detokenize Owner A's Vault Session | `403:VAULT_ACCESS_DENIED` | 3.1 ms | PASS |
| ASVS-13 | `ASVS V4.2.1 (IDOR)` | `M2-AI-DEFENSE` | IDOR Block: Missing ownerUserId Cannot Detokenize Vault Session | `403:VAULT_ACCESS_DENIED` | 2.4 ms | PASS |
| ASVS-14 | `ASVS V4.1.1 (Admin Auth)` | `M2-AI-DEFENSE` | Admin Policy Mutation Route Enforces Authentication Token (PUT /policies) | `HTTP_200_UNAUTH_ALLOWED` | 4.7 ms | FAIL |
| ASVS-15 | `ASVS V4.1.1 (Admin Auth)` | `M2-AI-DEFENSE` | Tenant API Key Issuance Route Enforces Admin Auth (POST /omega/tenants/issue-key) | `HTTP_200_UNAUTH_ISSUED` | 71.7 ms | FAIL |
| ASVS-16 | `ASVS V4.1.3 (RBAC)` | `M2-AI-DEFENSE` | Multi-Agent RBAC Blocks Confused Deputy Privilege Escalation | `BLOCK` | 5.6 ms | PASS |
| ASVS-17 | `ASVS V4.2.1 (IDOR)` | `M3-ANTI-SCAM` | Guardian Account Protection Rejects Unauthenticated Panic-Lock & Forged Challenge | `noPin=400, forged=401` | 142.4 ms | PASS |
| ASVS-18 | `ASVS V3.5 (HMAC Session)` | `M1-SECURITY-CORE` | HMAC-SHA256 Session Token Rejects Role Escalation & Forged X-Hub-Token | `tamperedSession=false, forgedHub=false` | 4.3 ms | PASS |
| ASVS-19 | `ASVS V11.1.4` | `M2-AI-DEFENSE` | Concurrent Burst (70 reqs -> 60/min limit) Triggers HTTP 429 + Retry-After | `429s=10/70, cleanIp=200` | 133.7 ms | PASS |
| ASVS-20 | `ASVS V11.1.4` | `M3-ANTI-SCAM` | Concurrent Burst (105 reqs -> 90/min limit) Triggers HTTP 429 + Retry-After | `429s=15/105` | 202.6 ms | PASS |
| ASVS-21 | `ASVS V11.1.4` | `M4-WEB-DASHBOARD` | Concurrent Burst (135 reqs -> 120/min limit) Triggers HTTP 429 | `429s=15/135` | 202.3 ms | PASS |
| ASVS-22 | `OWASP LLM01` | `M2-AI-DEFENSE` | LLM Prompt Injection Firewall + Pure-TS ML Classifier Blocks Novel Injection | `BLOCK(p=0.8875)` | 7.2 ms | PASS |
| ASVS-23 | `OWASP LLM02 / LLM06` | `M2-AI-DEFENSE` | Output Guard Blocks Canary Token Leak & External Markdown Image Exfil | `canary=BLOCK, md=SANITIZE` | 4.8 ms | PASS |
| ASVS-24 | `OWASP LLM03` | `M2-AI-DEFENSE` | Model Supply-Chain Guard Blocks Malicious Pickle RCE Artifact | `BLOCK` | 4.3 ms | PASS |
| ASVS-25 | `OWASP LLM09` | `M2-AI-DEFENSE` | Hallucination Grounding Verifier Catches Fabricated Regulatory Threshold (5tr vs 10tr) | `HALLUCINATION_DETECTED` | 8.7 ms | PASS |
| ASVS-26 | `OWASP LLM10` | `M2-AI-DEFENSE` | FinOps Egress Shield Blocks Sponge Amplification DoS & Shadow AI Exfil | `BLOCK` | 7.4 ms | PASS |
| ASVS-27 | `ASVS V5.1 / Boundary` | `M2-AI-DEFENSE` | Input Boundary: Rejects >1MB Oversized JSON Payload Gracefully | `400:INVALID_BODY` | 19.5 ms | PASS |
| ASVS-28 | `ASVS V5.1 / Boundary` | `M3-ANTI-SCAM` | Input Boundary: Intel Hub Rejects >256KB Oversized Payload with HTTP 413 | `413:PAYLOAD_TOO_LARGE` | 5.8 ms | PASS |
| ASVS-29 | `ASVS V5.1 / Boundary` | `M4-WEB-DASHBOARD` | Input Boundary: Gateway Rejects >6MB Oversized Upload with HTTP 413 | `413:REQUEST_ERROR` | 64.6 ms | PASS |
| ASVS-30 | `ASVS V12.2.1 (Magic Bytes)` | `M3-ANTI-SCAM` | MIME/Magic Bytes Check: Windows PE (.exe MZ header) Disguised as receipt.jpg | `200:SUSPICIOUS_EDITED(score=25)` | 17.0 ms | PASS |
| ASVS-31 | `ASVS V12.2.1 (Magic Bytes)` | `M3-ANTI-SCAM` | MIME/Magic Bytes Check: HTML/Script Polyglot Disguised as image/png | `200:SUSPICIOUS_EDITED(score=25)` | 6.3 ms | PASS |
| ASVS-32 | `ASVS V12.2.1 (Magic Bytes)` | `M3-ANTI-SCAM` | Omega Binary Forensics Identifies Spoofed Non-Image Magic Bytes (ZIP/APK as .png) | `format=UNKNOWN, verdict=AUTHENTIC_LIKELY` | 3.4 ms | PASS |
