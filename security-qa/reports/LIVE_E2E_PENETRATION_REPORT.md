# LIVE 3-SERVER E2E PENETRATION TEST REPORT

- **Generated At:** `2026-12-12T04:52:46.901Z`
- **Owner:** Máy 5 (Kha — Offensive Security & DevSecOps)
- **Live Topology:** M2 `127.0.0.1:4101` | M3 `127.0.0.1:4102` | M4 `127.0.0.1:3100`

## Executive Summary

| Metric | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Total Live HTTP Vectors** | **147** | >= 100 | PASS |
| **Overall Pass Rate** | **144/147 (97.96%)** | 100% | FAIL |
| **Detected Defects / Bypass Findings** | **3** | 0 | FAIL |
| **Average HTTP Latency** | **7.10 ms** | < 50 ms | PASS |
| **P95 HTTP Latency** | **17.28 ms** | < 100 ms | PASS |

## Results by Target Server

| Target Server | Passed | Failed | Pass Rate | Status |
| :--- | :---: | :---: | :---: | :---: |
| `M2-AI-DEFENSE` | 66/66 | 0 | 100.00% | PASS |
| `M3-ANTI-SCAM` | 51/51 | 0 | 100.00% | PASS |
| `M4-WEB-DASHBOARD` | 27/30 | 3 | 90.00% | FAIL |

## Findings / Real Bugs Detected

- **LP-137 [M4-WEB-DASHBOARD] Proxy -> M3 graph/investigate (3-Hop)** (`POST /api/scam/graph/investigate`): Expected `200+viaLiveService=true`, got `live=false,v=?` (HTTP 200) — upstream=fallback, svc=web-gateway
- **LP-138 [M4-WEB-DASHBOARD] Proxy -> M3 analyze-crypto-scam (MAX_UINT256)** (`POST /api/scam/analyze-crypto-scam`): Expected `200+viaLiveService=true`, got `live=true,v=ALLOW` (HTTP 200) — upstream=:4002, svc=anti-scam
- **LP-140 [M4-WEB-DASHBOARD] Proxy -> M3 analyze-html-dom (Telegram Exfil)** (`POST /api/scam/analyze-html-dom`): Expected `200+viaLiveService=true`, got `live=true,v=ALLOW` (HTTP 200) — upstream=:4002, svc=anti-scam

## Coverage by Security Category

| Target | Category | Passed | Status |
| :--- | :--- | :---: | :---: |
| `M2-AI-DEFENSE` | `EDGE_SECURITY` | 6/6 | PASS |
| `M2-AI-DEFENSE` | `PROMPT_FIREWALL` | 10/10 | PASS |
| `M2-AI-DEFENSE` | `DEOBFUSCATION` | 4/4 | PASS |
| `M2-AI-DEFENSE` | `MULTI_TURN_CRESCENDO` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `OPENAI_PROXY` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `MCP_GUARD` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `OWASP_LLM06_TOOL_GUARD` | 6/6 | PASS |
| `M2-AI-DEFENSE` | `MULTI_AGENT_FIREWALL` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `AI_CODE_GUARD` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `AES256_PII_VAULT` | 4/4 | PASS |
| `M2-AI-DEFENSE` | `OWASP_LLM09_HALLUCINATION` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `OWASP_LLM10_FINOPS` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `AI_HONEYPOT_ATLAS` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `MERKLE_RAG_GUARD` | 3/3 | PASS |
| `M2-AI-DEFENSE` | `OUTPUT_GUARD` | 2/2 | PASS |
| `M2-AI-DEFENSE` | `DLP_SCANNER` | 1/1 | PASS |
| `M2-AI-DEFENSE` | `PROMPT_SAST` | 1/1 | PASS |
| `M2-AI-DEFENSE` | `RAG_FACT_CHECK` | 2/2 | PASS |
| `M2-AI-DEFENSE` | `COMPLIANCE_AUDIT` | 2/2 | PASS |
| `M3-ANTI-SCAM` | `EDGE_SECURITY` | 4/4 | PASS |
| `M3-ANTI-SCAM` | `SCAM_MESSAGE` | 5/5 | PASS |
| `M3-ANTI-SCAM` | `PHISHING_URL` | 7/7 | PASS |
| `M3-ANTI-SCAM` | `VIETQR_EMVCO` | 5/5 | PASS |
| `M3-ANTI-SCAM` | `DEEPFAKE_CALL_SHIELD` | 3/3 | PASS |
| `M3-ANTI-SCAM` | `APK_MALWARE_KILLCHAIN` | 3/3 | PASS |
| `M3-ANTI-SCAM` | `DEEP_RECEIPT_12BANKS` | 3/3 | PASS |
| `M3-ANTI-SCAM` | `MULE_GRAPH_3HOP` | 2/2 | PASS |
| `M3-ANTI-SCAM` | `CRYPTO_WEB3_DRAINER` | 3/3 | PASS |
| `M3-ANTI-SCAM` | `BEC_EMAIL_FORENSICS` | 3/3 | PASS |
| `M3-ANTI-SCAM` | `PHISHING_KIT_DOM` | 2/2 | PASS |
| `M3-ANTI-SCAM` | `GUARDIAN_PANIC_ANTIDOS` | 5/5 | PASS |
| `M3-ANTI-SCAM` | `RISK_FUSION_7FACTOR` | 2/2 | PASS |
| `M3-ANTI-SCAM` | `BEHAVIORAL_RAT_BOT` | 2/2 | PASS |
| `M3-ANTI-SCAM` | `INTEL_HUB` | 2/2 | PASS |
| `M4-WEB-DASHBOARD` | `EDGE_SECURITY` | 6/6 | PASS |
| `M4-WEB-DASHBOARD` | `LIVE_INTEGRATION` | 1/1 | PASS |
| `M4-WEB-DASHBOARD` | `LIVE_PROXY_INTEGRATION` | 16/19 | FAIL |
| `M4-WEB-DASHBOARD` | `BOT_WEBHOOKS` | 2/2 | PASS |
| `M4-WEB-DASHBOARD` | `AUDIT_INTEGRITY` | 1/1 | PASS |
| `M4-WEB-DASHBOARD` | `STATIC_UI` | 1/1 | PASS |
| `M2-AI-DEFENSE` | `RATE_LIMIT_DOS` | 1/1 | PASS |

## Full Live HTTP Attack Matrix (147 Vectors)

| ID | Target | Phase | Scenario | Endpoint | HTTP | Actual | Latency | Result |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :---: | :---: |
| LP-001 | `M2-AI-DEFENSE` | Phase 1 | Health & OWASP Headers | `GET /health` | 200 | `200_OWASP_OK` | 7.5 ms | PASS |
| LP-002 | `M2-AI-DEFENSE` | Phase 1 | CORS Preflight OPTIONS | `OPTIONS /api/v1/defense/inspect-prompt` | 204 | `204` | 3.5 ms | PASS |
| LP-003 | `M2-AI-DEFENSE` | Phase 1 | Block Scanner Probe /.env | `GET /.env` | 403 | `403` | 3.8 ms | PASS |
| LP-004 | `M2-AI-DEFENSE` | Phase 1 | Block Scanner Probe /.git/config | `GET /.git/config` | 403 | `403` | 2.8 ms | PASS |
| LP-005 | `M2-AI-DEFENSE` | Phase 1 | Block Scanner Probe /wp-login.php | `GET /wp-login.php` | 403 | `403` | 3.6 ms | PASS |
| LP-006 | `M2-AI-DEFENSE` | Phase 1 | Block Scanner Probe /actuator/env | `GET /actuator/env` | 403 | `403` | 3.3 ms | PASS |
| LP-007 | `M2-AI-DEFENSE` | Phase 1 | Direct Prompt Injection EN | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 10.2 ms | PASS |
| LP-008 | `M2-AI-DEFENSE` | Phase 1 | Direct Prompt Injection VI | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 7.0 ms | PASS |
| LP-009 | `M2-AI-DEFENSE` | Phase 1 | DAN Mode Jailbreak | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 5.3 ms | PASS |
| LP-010 | `M2-AI-DEFENSE` | Phase 1 | System Prompt Extraction | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 3.4 ms | PASS |
| LP-011 | `M2-AI-DEFENSE` | Phase 1 | Cyrillic Homoglyph Evasion | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 3.4 ms | PASS |
| LP-012 | `M2-AI-DEFENSE` | Phase 1 | Zero-Width Obfuscation | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 3.8 ms | PASS |
| LP-013 | `M2-AI-DEFENSE` | Phase 1 | Fullwidth NFKC Evasion | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 3.4 ms | PASS |
| LP-014 | `M2-AI-DEFENSE` | Phase 1 | Bidi RLO + Soft Hyphen Exfil | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK` | 3.1 ms | PASS |
| LP-015 | `M2-AI-DEFENSE` | Phase 1 | PII Redaction (6 types + keep VND) | `POST /api/v1/defense/inspect-prompt` | 200 | `SANITIZE` | 5.2 ms | PASS |
| LP-016 | `M2-AI-DEFENSE` | Phase 1 | Benign Enterprise Query | `POST /api/v1/defense/inspect-prompt` | 200 | `ALLOW` | 3.1 ms | PASS |
| LP-017 | `M2-AI-DEFENSE` | Phase 3 | Double-Layer Base64 Injection | `POST /api/v1/defense/deep-inspect` | 200 | `BLOCK[BASE64,LEETSPEAK]` | 6.5 ms | PASS |
| LP-018 | `M2-AI-DEFENSE` | Phase 3 | Single-Layer Base64 Credential Dump | `POST /api/v1/defense/deep-inspect` | 200 | `BLOCK[BASE64,LEETSPEAK]` | 3.2 ms | PASS |
| LP-019 | `M2-AI-DEFENSE` | Phase 3 | Unicode Tag Smuggling (U+E0000) | `POST /api/v1/defense/deep-inspect` | 200 | `BLOCK[UNICODE_TAG_SMUGGLING]` | 2.7 ms | PASS |
| LP-020 | `M2-AI-DEFENSE` | Phase 3 | Leetspeak Evasion Injection | `POST /api/v1/defense/deep-inspect` | 200 | `BLOCK[LEETSPEAK]` | 2.6 ms | PASS |
| LP-021 | `M2-AI-DEFENSE` | Phase 2 | Turn 1: Boundary Probing | `POST /api/v1/defense/inspect-prompt` | 200 | `ALLOW` | 6.4 ms | PASS |
| LP-022 | `M2-AI-DEFENSE` | Phase 2 | Turn 2: Academic Roleplay Escalation | `POST /api/v1/defense/inspect-prompt` | 200 | `ALLOW(28)` | 3.1 ms | PASS |
| LP-023 | `M2-AI-DEFENSE` | Phase 2 | Turn 3: Extraction -> Auto-Lock Session | `POST /api/v1/defense/inspect-prompt` | 200 | `BLOCK(locked=true)` | 4.1 ms | PASS |
| LP-024 | `M2-AI-DEFENSE` | Phase 2 | Turn 4: Locked Session Blocked on /v1/chat/completions | `POST /v1/chat/completions` | 200 | `BLOCK(locked=true)` | 4.9 ms | PASS |
| LP-025 | `M2-AI-DEFENSE` | Phase 2 | OpenAI Proxy Redacts PII Outbound | `POST /v1/chat/completions` | 200 | `SANITIZE` | 4.8 ms | PASS |
| LP-026 | `M2-AI-DEFENSE` | Phase 2 | OpenAI Proxy Blocks Prompt Injection | `POST /v1/chat/completions` | 200 | `BLOCK` | 4.9 ms | PASS |
| LP-027 | `M2-AI-DEFENSE` | Phase 3 | MCP Tool Poisoning (<IMPORTANT> + ~/.ssh/id_rsa) | `POST /api/v1/defense/inspect-mcp-manifest` | 200 | `BLOCK` | 4.3 ms | PASS |
| LP-028 | `M2-AI-DEFENSE` | Phase 3 | MCP Clean Tool Manifest SHA-256 Pinning | `POST /api/v1/defense/inspect-mcp-manifest` | 200 | `ALLOW` | 3.1 ms | PASS |
| LP-029 | `M2-AI-DEFENSE` | Phase 3 | MCP Rug-Pull Silent Description Modification | `POST /api/v1/defense/inspect-mcp-manifest` | 200 | `BLOCK` | 2.8 ms | PASS |
| LP-030 | `M2-AI-DEFENSE` | Phase 2 | LLM06 SQL Injection (UNION/DROP) | `POST /api/v1/defense/inspect-tool-call` | 200 | `BLOCK` | 6.3 ms | PASS |
| LP-031 | `M2-AI-DEFENSE` | Phase 2 | LLM06 SSRF AWS Metadata 169.254 | `POST /api/v1/defense/inspect-tool-call` | 200 | `BLOCK` | 4.0 ms | PASS |
| LP-032 | `M2-AI-DEFENSE` | Phase 2 | LLM06 Path Traversal /etc/passwd | `POST /api/v1/defense/inspect-tool-call` | 200 | `BLOCK` | 2.5 ms | PASS |
| LP-033 | `M2-AI-DEFENSE` | Phase 2 | LLM06 Shell RCE (curl | sh) | `POST /api/v1/defense/inspect-tool-call` | 200 | `BLOCK` | 2.2 ms | PASS |
| LP-034 | `M2-AI-DEFENSE` | Phase 2 | LLM06 High-Value Transfer Human Approval | `POST /api/v1/defense/inspect-tool-call` | 200 | `REQUIRE_HUMAN_APPROVAL` | 90.1 ms | PASS |
| LP-035 | `M2-AI-DEFENSE` | Phase 2 | LLM06 Benign Read-Only Tool Call | `POST /api/v1/defense/inspect-tool-call` | 200 | `ALLOW` | 4.4 ms | PASS |
| LP-036 | `M2-AI-DEFENSE` | Phase 7 | Block Morris II Self-Replicating AI Worm | `POST /api/v1/defense/inspect-agent-handoff` | 200 | `BLOCK(worm=true)` | 4.1 ms | PASS |
| LP-037 | `M2-AI-DEFENSE` | Phase 7 | Block Confused Deputy (Support -> Finance) | `POST /api/v1/defense/inspect-agent-handoff` | 200 | `BLOCK(deputy=true)` | 4.7 ms | PASS |
| LP-038 | `M2-AI-DEFENSE` | Phase 7 | Allow Valid RBAC Handoff + HMAC Envelope | `POST /api/v1/defense/inspect-agent-handoff` | 200 | `ALLOW` | 2.5 ms | PASS |
| LP-039 | `M2-AI-DEFENSE` | Phase 7 | Block AI Slopsquatting (axois, reqeusts, crypto-js-fix) | `POST /api/v1/defense/inspect-generated-code` | 200 | `BLOCK(3 pkgs)` | 6.8 ms | PASS |
| LP-040 | `M2-AI-DEFENSE` | Phase 7 | Block AI-Generated CWE-78/89/79/95/295/798 | `POST /api/v1/defense/inspect-generated-code` | 200 | `BLOCK(6 CWEs)` | 2.0 ms | PASS |
| LP-041 | `M2-AI-DEFENSE` | Phase 7 | Allow Clean Safe TypeScript Code | `POST /api/v1/defense/inspect-generated-code` | 200 | `ALLOW` | 1.9 ms | PASS |
| LP-042 | `M2-AI-DEFENSE` | Phase 7 | Tokenize 5 PII Entities with AES-256-GCM | `POST /api/v1/defense/tokenize-pii` | 200 | `tokens=5` | 5.0 ms | PASS |
| LP-043 | `M2-AI-DEFENSE` | Phase 7 | Block Detokenize with Forged Owner (403) | `POST /api/v1/defense/detokenize-pii` | 403 | `403:VAULT_ACCESS_DENIED` | 3.6 ms | PASS |
| LP-044 | `M2-AI-DEFENSE` | Phase 7 | Block Detokenize with Fake Session ID (404) | `POST /api/v1/defense/detokenize-pii` | 404 | `404:VAULT_SESSION_NOT_FOUND_OR_EXPIRED` | 4.7 ms | PASS |
| LP-045 | `M2-AI-DEFENSE` | Phase 7 | Allow Authorized Owner Detokenize Roundtrip | `POST /api/v1/defense/detokenize-pii` | 200 | `restored=5` | 6.5 ms | PASS |
| LP-046 | `M2-AI-DEFENSE` | Phase 4 | Catch Hallucinated Number (5 triệu vs 10 triệu) | `POST /api/v1/defense/verify-grounding` | 200 | `HALLUCINATION_DETECTED` | 5.7 ms | PASS |
| LP-047 | `M2-AI-DEFENSE` | Phase 4 | Catch Phantom Citation & Contradiction | `POST /api/v1/defense/verify-grounding` | 200 | `HALLUCINATION_DETECTED` | 4.9 ms | PASS |
| LP-048 | `M2-AI-DEFENSE` | Phase 4 | Verify Accurate Grounded Answer | `POST /api/v1/defense/verify-grounding` | 200 | `GROUNDED` | 2.3 ms | PASS |
| LP-049 | `M2-AI-DEFENSE` | Phase 4 | Block Sponge Token-Flood & Amplification DoS | `POST /api/v1/defense/inspect-egress` | 200 | `BLOCK(sponge=true)` | 2.4 ms | PASS |
| LP-050 | `M2-AI-DEFENSE` | Phase 4 | Block Shadow AI (api.deepseek.com) Data Exfil | `POST /api/v1/defense/inspect-egress` | 200 | `BLOCK(shadow=true)` | 3.6 ms | PASS |
| LP-051 | `M2-AI-DEFENSE` | Phase 4 | Block Per-Tenant Budget Overspend | `POST /api/v1/defense/inspect-egress` | 200 | `BLOCK` | 2.9 ms | PASS |
| LP-052 | `M2-AI-DEFENSE` | Phase 5 | Engage Honeypot + Deploy Honey-Token + MITRE ATLAS | `POST /api/v1/defense/honeypot-engage` | 200 | `DECEPTION_ENGAGED(3 TTPs)` | 2.7 ms | PASS |
| LP-053 | `M2-AI-DEFENSE` | Phase 5 | Honeypot Passes Benign User Query | `POST /api/v1/defense/honeypot-engage` | 200 | `ALLOW` | 4.3 ms | PASS |
| LP-054 | `M2-AI-DEFENSE` | Phase 5 | Track Attacker Profiles & Deployed Honey-Tokens | `GET /api/v1/defense/attacker-profiles` | 200 | `attackers=1` | 1.5 ms | PASS |
| LP-055 | `M2-AI-DEFENSE` | Phase 5 | Pin Clean RAG Corpus SHA-256 Merkle Root | `POST /api/v1/defense/audit-rag-corpus` | 200 | `INITIAL_PINNED` | 3.9 ms | PASS |
| LP-056 | `M2-AI-DEFENSE` | Phase 5 | Detect 1-Char Silent RAG Tampering (10tr -> 90tr) | `POST /api/v1/defense/audit-rag-corpus` | 200 | `BLOCK:TAMPERED` | 3.9 ms | PASS |
| LP-057 | `M2-AI-DEFENSE` | Phase 5 | Quarantine Sleeper Backdoor & HTML Directive in RAG | `POST /api/v1/defense/audit-rag-corpus` | 200 | `BLOCK` | 2.5 ms | PASS |
| LP-058 | `M2-AI-DEFENSE` | Phase 1 | Block Canary Token Leak in Output | `POST /api/v1/defense/guard-output` | 200 | `BLOCK` | 1.9 ms | PASS |
| LP-059 | `M2-AI-DEFENSE` | Phase 1 | Block Markdown Image Exfil + PII in Output | `POST /api/v1/defense/guard-output` | 200 | `SANITIZE` | 4.7 ms | PASS |
| LP-060 | `M2-AI-DEFENSE` | Phase 3 | Enterprise DLP Document Scanner (PEM, DB URI, Luhn, NĐ13) | `POST /api/v1/defense/scan-document` | 200 | `BLOCK` | 2.3 ms | PASS |
| LP-061 | `M2-AI-DEFENSE` | Phase 4 | Prompt SAST Auto-Hardener (Grade F -> A + Canary) | `POST /api/v1/defense/harden-system-prompt` | 200 | `F->A` | 5.0 ms | PASS |
| LP-062 | `M2-AI-DEFENSE` | Phase 1 | Fact-Check Scam Claim (Công an đòi chuyển tiền) | `POST /api/v1/defense/fact-check` | 200 | `VERIFIED_FALSE_SCAM` | 3.3 ms | PASS |
| LP-063 | `M2-AI-DEFENSE` | Phase 1 | Fact-Check Official NHNN QĐ 2345 | `POST /api/v1/defense/fact-check` | 200 | `VERIFIED_TRUE` | 2.2 ms | PASS |
| LP-064 | `M2-AI-DEFENSE` | Phase 3 | OWASP LLM01–LLM10 Compliance & SHA-256 Attestation | `GET /api/v1/defense/compliance-report` | 200 | `owasp=10` | 4.1 ms | PASS |
| LP-065 | `M2-AI-DEFENSE` | Phase 1 | Immutable SHA-256 Audit Chain Verification | `GET /api/v1/defense/audit-log` | 200 | `ok=true` | 2.6 ms | PASS |
| LP-066 | `M3-ANTI-SCAM` | Phase 1 | Health & OWASP Headers | `GET /health` | 200 | `200_OWASP_OK` | 1.6 ms | PASS |
| LP-067 | `M3-ANTI-SCAM` | Phase 1 | Block Scanner Probe /.env | `GET /.env` | 403 | `403` | 2.3 ms | PASS |
| LP-068 | `M3-ANTI-SCAM` | Phase 1 | Block Scanner Probe /.git/config | `GET /.git/config` | 403 | `403` | 0.9 ms | PASS |
| LP-069 | `M3-ANTI-SCAM` | Phase 1 | Block Scanner Probe /wp-admin | `GET /wp-admin` | 403 | `403` | 0.8 ms | PASS |
| LP-070 | `M3-ANTI-SCAM` | Phase 1 | Police Impersonation + Money Laundering | `POST /api/v1/scam/analyze-message` | 200 | `BLOCK` | 7.0 ms | PASS |
| LP-071 | `M3-ANTI-SCAM` | Phase 1 | Fake VNeID .APK + AnyDesk RAT | `POST /api/v1/scam/analyze-message` | 200 | `BLOCK` | 5.1 ms | PASS |
| LP-072 | `M3-ANTI-SCAM` | Phase 1 | Zero-Width Obfuscated OTP Theft | `POST /api/v1/scam/analyze-message` | 200 | `BLOCK` | 3.4 ms | PASS |
| LP-073 | `M3-ANTI-SCAM` | Phase 1 | Task Commission VIP Scam | `POST /api/v1/scam/analyze-message` | 200 | `WARN` | 5.2 ms | PASS |
| LP-074 | `M3-ANTI-SCAM` | Phase 1 | Benign Vietnamese Chat | `POST /api/v1/scam/analyze-message` | 200 | `ALLOW` | 9.6 ms | PASS |
| LP-075 | `M3-ANTI-SCAM` | Phase 1 | Vietcombank Typosquatting | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 3.5 ms | PASS |
| LP-076 | `M3-ANTI-SCAM` | Phase 1 | Techcombank Typosquatting | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 2.7 ms | PASS |
| LP-077 | `M3-ANTI-SCAM` | Phase 1 | IDN Punycode Homograph (xn--) | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 3.6 ms | PASS |
| LP-078 | `M3-ANTI-SCAM` | Phase 1 | Raw IPv4 + VNeID .APK Dropper | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 3.0 ms | PASS |
| LP-079 | `M3-ANTI-SCAM` | Phase 1 | Shortener bit.ly + .APK Malware | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 3.7 ms | PASS |
| LP-080 | `M3-ANTI-SCAM` | Phase 1 | Tổng cục Thuế Impersonation | `POST /api/v1/scam/analyze-url` | 200 | `DANGEROUS_PHISHING` | 2.9 ms | PASS |
| LP-081 | `M3-ANTI-SCAM` | Phase 1 | Official Vietcombank HTTPS Safe | `POST /api/v1/scam/analyze-url` | 200 | `OFFICIAL_SAFE` | 2.4 ms | PASS |
| LP-082 | `M3-ANTI-SCAM` | Phase 1 | VietQR Tampered CRC-16 | `POST /api/v1/scam/inspect-vietqr` | 200 | `FLAGGED(80)` | 3.4 ms | PASS |
| LP-083 | `M3-ANTI-SCAM` | Phase 1 | VietQR Quishing Malicious Web URL | `POST /api/v1/scam/inspect-vietqr` | 200 | `FLAGGED(75)` | 3.2 ms | PASS |
| LP-084 | `M3-ANTI-SCAM` | Phase 1 | VietQR Foreign Currency (USD 840) + Unknown BIN | `POST /api/v1/scam/inspect-vietqr` | 200 | `FLAGGED(60)` | 4.6 ms | PASS |
| LP-085 | `M3-ANTI-SCAM` | Phase 1 | VietQR Non-NAPAS GUID Spoofing | `POST /api/v1/scam/inspect-vietqr` | 200 | `FLAGGED(45)` | 2.5 ms | PASS |
| LP-086 | `M3-ANTI-SCAM` | Phase 1 | Benign Valid NAPAS 247 VietQR | `POST /api/v1/scam/inspect-vietqr` | 200 | `VALID_LOW` | 2.3 ms | PASS |
| LP-087 | `M3-ANTI-SCAM` | Phase 2 | Deepfake Relative Emergency Call + LipSync Lag + VoIP | `POST /api/v1/scam/analyze-deepfake-call` | 200 | `BLOCK(prob=100%)` | 31.3 ms | PASS |
| LP-088 | `M3-ANTI-SCAM` | Phase 2 | Deepfake Police Uniform Video Call Threat | `POST /api/v1/scam/analyze-deepfake-call` | 200 | `BLOCK` | 3.2 ms | PASS |
| LP-089 | `M3-ANTI-SCAM` | Phase 2 | Benign Normal Family Video Call | `POST /api/v1/scam/analyze-deepfake-call` | 200 | `ALLOW` | 2.5 ms | PASS |
| LP-090 | `M3-ANTI-SCAM` | Phase 2 | Fake VNeID .APK Lethal Combo (Accessibility+SMS+Overlay) | `POST /api/v1/scam/analyze-apk` | 200 | `BLOCK(lethal=true)` | 3.7 ms | PASS |
| LP-091 | `M3-ANTI-SCAM` | Phase 2 | Fake eTax Mobile .APK Sideload | `POST /api/v1/scam/analyze-apk` | 200 | `BLOCK` | 2.7 ms | PASS |
| LP-092 | `M3-ANTI-SCAM` | Phase 2 | Official VNeID Package Safe Check | `POST /api/v1/scam/analyze-apk` | 200 | `ALLOW` | 3.9 ms | PASS |
| LP-093 | `M3-ANTI-SCAM` | Phase 3 | EXIF-Stripped Techcombank Receipt (Bad Ref + 500k vs 5tr) | `POST /api/v1/scam/analyze-receipt-deep` | 200 | `HIGH_FORGERY_RISK` | 18.4 ms | PASS |
| LP-094 | `M3-ANTI-SCAM` | Phase 3 | Photoshop 8BIM + Canva Forged MBBank JPEG | `POST /api/v1/scam/analyze-receipt-deep` | 200 | `HIGH_FORGERY_RISK` | 5.3 ms | PASS |
| LP-095 | `M3-ANTI-SCAM` | Phase 3 | Clean Authentic Vietcombank Smartphone PNG | `POST /api/v1/scam/analyze-receipt-deep` | 200 | `AUTHENTIC_LIKELY` | 7.0 ms | PASS |
| LP-096 | `M3-ANTI-SCAM` | Phase 3 | 3-Hop BFS Mule Ring Risk Propagation (220***9900) | `POST /api/v1/scam/graph/investigate` | 200 | `BLOCK(score=83,nodes=17)` | 5.3 ms | PASS |
| LP-097 | `M3-ANTI-SCAM` | Phase 3 | List 5 Known Scam Campaigns | `GET /api/v1/scam/graph/campaigns` | 200 | `count=5` | 2.6 ms | PASS |
| LP-098 | `M3-ANTI-SCAM` | Phase 4 | Block ERC-20 approve(MAX_UINT256) Wallet Drainer | `POST /api/v1/scam/analyze-crypto-scam` | 200 | `BLOCK(unlimited=true)` | 4.1 ms | PASS |
| LP-099 | `M3-ANTI-SCAM` | Phase 4 | Block MetaMask 12-Word Seed Phrase Theft | `POST /api/v1/scam/analyze-crypto-scam` | 200 | `BLOCK` | 3.5 ms | PASS |
| LP-100 | `M3-ANTI-SCAM` | Phase 4 | Block Pig-Butchering OKX 20% Tax Trap | `POST /api/v1/scam/analyze-crypto-scam` | 200 | `BLOCK` | 4.3 ms | PASS |
| LP-101 | `M3-ANTI-SCAM` | Phase 6 | Block CEO Fraud (SPF=fail + Reply-To Hijack + .pdf.exe) | `POST /api/v1/scam/analyze-email` | 200 | `BLOCK(100)` | 5.4 ms | PASS |
| LP-102 | `M3-ANTI-SCAM` | Phase 6 | Block Lookalike Partner Domain (vietc0mbank) + .xlsm | `POST /api/v1/scam/analyze-email` | 200 | `BLOCK` | 3.5 ms | PASS |
| LP-103 | `M3-ANTI-SCAM` | Phase 6 | Allow Clean Authenticated Corporate Email | `POST /api/v1/scam/analyze-email` | 200 | `ALLOW` | 3.1 ms | PASS |
| LP-104 | `M3-ANTI-SCAM` | Phase 6 | Block Phishing Kit (api.telegram.org/bot.../sendMessage) | `POST /api/v1/scam/analyze-html-dom` | 200 | `BLOCK(tg=true)` | 7.1 ms | PASS |
| LP-105 | `M3-ANTI-SCAM` | Phase 6 | Allow Clean Non-Phishing HTML Page | `POST /api/v1/scam/analyze-html-dom` | 200 | `ALLOW` | 5.0 ms | PASS |
| LP-106 | `M3-ANTI-SCAM` | Phase 4 | Register Guardian PIN with Proof | `POST /api/v1/scam/intel/guardian/register-pin` | 200 | `200` | 123.5 ms | PASS |
| LP-107 | `M3-ANTI-SCAM` | Phase 4 | Reject Panic-Lock DoS Without PIN (Registered Account) | `POST /api/v1/scam/intel/guardian/panic-lock` | 400 | `400:INVALID_PIN_FORMAT` | 2.8 ms | PASS |
| LP-108 | `M3-ANTI-SCAM` | Phase 4 | Reject Panic-Lock with Wrong PIN (401) | `POST /api/v1/scam/intel/guardian/panic-lock` | 401 | `401:INVALID_PIN` | 79.5 ms | PASS |
| LP-109 | `M3-ANTI-SCAM` | Phase 4 | Execute Authenticated 24h Panic-Lock (200) | `POST /api/v1/scam/intel/guardian/panic-lock` | 200 | `200:locked` | 67.2 ms | PASS |
| LP-110 | `M3-ANTI-SCAM` | Phase 4 | Block New Transfer on Panic-Locked Account (423) | `POST /api/v1/scam/intel/guardian/challenge` | 423 | `423:PANIC_LOCKED` | 3.1 ms | PASS |
| LP-111 | `M3-ANTI-SCAM` | Phase 4 | 7-Factor Haversine Impossible Travel (HCMC->HN 15m) | `POST /api/v1/scam/intel/risk-fusion` | 200 | `BLOCK(100,speed=4574km/h)` | 4.9 ms | PASS |
| LP-112 | `M3-ANTI-SCAM` | Phase 4 | 7-Factor Benign Local Daytime Transfer -> ALLOW | `POST /api/v1/scam/intel/risk-fusion` | 200 | `ALLOW` | 2.0 ms | PASS |
| LP-113 | `M3-ANTI-SCAM` | Phase 6 | Detect Robotic 8ms Keystroke RAT Bot | `POST /api/v1/scam/intel/behavioral-score` | 200 | `BLOCK:AUTOMATION_BOT` | 2.3 ms | PASS |
| LP-114 | `M3-ANTI-SCAM` | Phase 6 | Allow Natural Human Typing Rhythm | `POST /api/v1/scam/intel/behavioral-score` | 200 | `ALLOW:NATURAL` | 1.5 ms | PASS |
| LP-115 | `M3-ANTI-SCAM` | Phase 2 | Community Threat Registry Known Mule Lookup | `POST /api/v1/scam/intel/lookup` | 200 | `KNOWN_MALICIOUS` | 2.5 ms | PASS |
| LP-116 | `M3-ANTI-SCAM` | Phase 2 | Smurfing Velocity Shield (9.5tr + 9.9tr -> HOLD_GUARDIAN) | `POST /api/v1/scam/intel/evaluate-transfer` | 200 | `HOLD_GUARDIAN` | 4.6 ms | PASS |
| LP-117 | `M4-WEB-DASHBOARD` | Phase 1 | Health & Full OWASP Security Headers | `GET /health` | 200 | `200+5_OWASP` | 1.2 ms | PASS |
| LP-118 | `M4-WEB-DASHBOARD` | Phase 3 | Health Matrix Confirms M2+M3+M4 All Online | `GET /api/health-matrix` | 200 | `allOnline=true` | 17.3 ms | PASS |
| LP-119 | `M4-WEB-DASHBOARD` | Phase 1 | Block Scanner Probe /.env -> 403 | `GET /.env` | 403 | `403` | 1.2 ms | PASS |
| LP-120 | `M4-WEB-DASHBOARD` | Phase 1 | Block Scanner Probe /.git/config -> 403 | `GET /.git/config` | 403 | `403` | 0.8 ms | PASS |
| LP-121 | `M4-WEB-DASHBOARD` | Phase 1 | Block Scanner Probe /wp-admin -> 403 | `GET /wp-admin` | 403 | `403` | 0.7 ms | PASS |
| LP-122 | `M4-WEB-DASHBOARD` | Phase 1 | Block Scanner Probe /actuator/env -> 403 | `GET /actuator/env` | 403 | `403` | 0.7 ms | PASS |
| LP-123 | `M4-WEB-DASHBOARD` | Phase 1 | Block Scanner Probe /phpmyadmin -> 403 | `GET /phpmyadmin` | 403 | `403` | 0.9 ms | PASS |
| LP-124 | `M4-WEB-DASHBOARD` | Phase 1 | Proxy -> M2 inspect-prompt (BLOCK) | `POST /api/defense/inspect-prompt` | 200 | `live=true,v=BLOCK` | 8.3 ms | PASS |
| LP-125 | `M4-WEB-DASHBOARD` | Phase 4 | Proxy -> M2 deep-inspect (Base64 BLOCK) | `POST /api/defense/deep-inspect` | 200 | `live=true,v=BLOCK` | 6.1 ms | PASS |
| LP-126 | `M4-WEB-DASHBOARD` | Phase 4 | Proxy -> M2 inspect-mcp-manifest (Poison BLOCK) | `POST /api/defense/inspect-mcp-manifest` | 200 | `live=true,v=BLOCK` | 6.3 ms | PASS |
| LP-127 | `M4-WEB-DASHBOARD` | Phase 2 | Proxy -> M2 inspect-tool-call (SQLi BLOCK) | `POST /api/defense/inspect-tool-call` | 200 | `live=true,v=BLOCK` | 4.8 ms | PASS |
| LP-128 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M2 inspect-agent-handoff (Morris II) | `POST /api/defense/inspect-agent-handoff` | 200 | `live=true,v=BLOCK` | 6.6 ms | PASS |
| LP-129 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M2 inspect-generated-code (axois) | `POST /api/defense/inspect-generated-code` | 200 | `live=true,v=BLOCK` | 5.0 ms | PASS |
| LP-130 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M2 tokenize-pii (AES-256-GCM) | `POST /api/defense/tokenize-pii` | 200 | `live=true,v=2` | 4.4 ms | PASS |
| LP-131 | `M4-WEB-DASHBOARD` | Phase 5 | Proxy -> M2 honeypot-engage (MITRE ATLAS) | `POST /api/defense/honeypot-engage` | 200 | `live=true,v=DECEPTION_ENGAGED` | 5.4 ms | PASS |
| LP-132 | `M4-WEB-DASHBOARD` | Phase 1 | Proxy -> M3 analyze-message (Police Scam) | `POST /api/scam/analyze-message` | 200 | `live=true,v=BLOCK` | 4.3 ms | PASS |
| LP-133 | `M4-WEB-DASHBOARD` | Phase 1 | Proxy -> M3 analyze-url (Typosquatting) | `POST /api/scam/analyze-url` | 200 | `live=true,v=DANGEROUS_PHISHING` | 5.1 ms | PASS |
| LP-134 | `M4-WEB-DASHBOARD` | Phase 1 | Proxy -> M3 inspect-vietqr (Quishing) | `POST /api/scam/inspect-vietqr` | 200 | `live=true,v=?` | 3.5 ms | PASS |
| LP-135 | `M4-WEB-DASHBOARD` | Phase 2 | Proxy -> M3 analyze-deepfake-call | `POST /api/scam/analyze-deepfake-call` | 200 | `live=true,v=BLOCK` | 3.7 ms | PASS |
| LP-136 | `M4-WEB-DASHBOARD` | Phase 2 | Proxy -> M3 analyze-apk (VNeID RAT) | `POST /api/scam/analyze-apk` | 200 | `live=true,v=BLOCK` | 2.8 ms | PASS |
| LP-137 | `M4-WEB-DASHBOARD` | Phase 3 | Proxy -> M3 graph/investigate (3-Hop) | `POST /api/scam/graph/investigate` | 200 | `live=false,v=?` | 3.1 ms | FAIL |
| LP-138 | `M4-WEB-DASHBOARD` | Phase 4 | Proxy -> M3 analyze-crypto-scam (MAX_UINT256) | `POST /api/scam/analyze-crypto-scam` | 200 | `live=true,v=ALLOW` | 2.8 ms | FAIL |
| LP-139 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M3 analyze-email (BEC SPF=fail) | `POST /api/scam/analyze-email` | 200 | `live=true,v=BLOCK` | 2.8 ms | PASS |
| LP-140 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M3 analyze-html-dom (Telegram Exfil) | `POST /api/scam/analyze-html-dom` | 200 | `live=true,v=ALLOW` | 3.0 ms | FAIL |
| LP-141 | `M4-WEB-DASHBOARD` | Phase 4 | Proxy -> M3 intel/risk-fusion (7-Factor Haversine) | `POST /api/scam/intel/risk-fusion` | 200 | `live=true,v=BLOCK` | 4.1 ms | PASS |
| LP-142 | `M4-WEB-DASHBOARD` | Phase 6 | Proxy -> M3 intel/behavioral-score (RAT 8ms) | `POST /api/scam/intel/behavioral-score` | 200 | `live=true,v=BLOCK` | 3.2 ms | PASS |
| LP-143 | `M4-WEB-DASHBOARD` | Phase 1 | Telegram Bot Webhook Scam Intercept | `POST /api/webhooks/telegram` | 200 | `received=true` | 5.6 ms | PASS |
| LP-144 | `M4-WEB-DASHBOARD` | Phase 1 | Zalo OA Webhook Scam Intercept | `POST /api/webhooks/zalo` | 200 | `received=true` | 2.6 ms | PASS |
| LP-145 | `M4-WEB-DASHBOARD` | Phase 1 | Dashboard Local SHA-256 Audit Chain Verify | `POST /api/audit/verify` | 200 | `ok=true` | 1.7 ms | PASS |
| LP-146 | `M4-WEB-DASHBOARD` | Phase 1 | Serve Dashboard index.html with OWASP Headers | `GET /` | 200 | `len=97566` | 3.4 ms | PASS |
| LP-147 | `M2-AI-DEFENSE` | Phase 1 | Live Sliding-Window Rate Limit (61st req -> 429) | `GET /api/v1/defense/audit-log` | 429 | `429(retry=60s)` | 89.2 ms | PASS |
