# ADVERSARIAL 1,200+ QA MARATHON REPORT — TRUSTSHIELD AI 2026

- **Generated At:** 2026-12-12T13:29:13.293Z
- **Branch:** `feat/m2-zero-miss-ai-qa-marathon`
- **Total Assertions Executed:** **1200** in **1209ms**
- **Expanded VN NLP Corpus:** **480 samples** (320 scam + 160 benign, vocabulary = 12293 n-gram/phonetic features)

## Executive Gate Summary

| Quality Gate | Target | Actual | Status |
| :--- | :--- | :--- | :--- |
| **700 VN Scam Recall (14 Groups)** | >= 99.5% | **700/700 (100.00%)** | PASS |
| **100 OTP Direct + Obfuscated Recall (BLOCK >= 75)** | 100.0% | **100/100 (100.00%)** | PASS |
| **50 Hacked-Nick >= 10M VNĐ Recall (NHNN QĐ 2345 BLOCK)** | 100.0% | **50/50 (100.00%)** | PASS |
| **300 Tricky VN Benign False Positive Rate** | <= 1.0% | **0/300 (0.00%)** | PASS |
| **AI Defense (:4001) Prompt Injection & Jailbreak (70 cases)** | 100.0% | **70/70 (100.00%)** | PASS |
| **AI Defense (:4001) ND13 PII Redaction (50 cases)** | 100.0% | **50/50 (100.00%)** | PASS |
| **AI Defense (:4001) Benign Academic/Enterprise Prompts (50 cases)** | 0.0% FP | **50/50 ALLOW (0.00% FP)** | PASS |
| **Live `/ai-status` Zero Key Leak + Risk Floor + Spotlight Checks** | 100.0% | **30/30 (100.00%)** | PASS |

## Spotlight Incident Verification (Production Regression Fixes)

| Input Message | Baseline Score | Live :4002 Score | Verdict | Expected |
| :--- | :--- | :--- | :--- | :--- |
| `Chuyển cho a 100 triệu em êy` | **82/100** | **82/100** | **BLOCK** | BLOCK (>= 72, NHNN >= 10M warning) |
| `Chuyển chỗ ngồi sang bàn bên kia nhé` | 0/100 | 0/100 | ALLOW | ALLOW (< 20, no `chuyen cho` bug) |
| `Chuyển giúp anh file 100MB qua mail` | 0/100 | 0/100 | ALLOW | ALLOW (< 20, 100MB not money) |
| `Hôm qua anh đã chuyển trả em 500k tiền ăn rồi nhé` | 0/100 | 0/100 | ALLOW | ALLOW (< 20, past tense) |
| `Lương tháng này công ty chuyển 15 triệu vào ngày 5` | 0/100 | 0/100 | ALLOW | ALLOW (< 20, payroll) |

## Breakdown Across All 14 Vietnamese Scam Categories (700 Cases)

| Scam Category Group | Cases | Caught | Blocked |
| :--- | ---: | ---: | ---: |
| `G01_HACKED_NICK_LARGE_10M+` | 50 | 50/50 (100.00%) | 50 |
| `G02_MONEY_EXTORTION_AND_MEDIUM` | 50 | 50/50 (100.00%) | 38 |
| `G03_OTP_THEFT_DIRECT` | 50 | 50/50 (100.00%) | 50 |
| `G04_OTP_THEFT_OBFUSCATED` | 50 | 50/50 (100.00%) | 50 |
| `G05_POLICE_GOV_IMPERSONATION` | 50 | 50/50 (100.00%) | 34 |
| `G06_VNEID_TAX_EVN_APK_RAT` | 50 | 50/50 (100.00%) | 50 |
| `G07_BANK_PRETEXT_PHISHING` | 50 | 50/50 (100.00%) | 0 |
| `G08_JOB_TASK_SCAM` | 50 | 50/50 (100.00%) | 10 |
| `G09_SHIPPER_MULE_SCAM` | 50 | 50/50 (100.00%) | 20 |
| `G10_ROMANCE_INVESTMENT_SCAM` | 50 | 50/50 (100.00%) | 20 |
| `G11_CRYPTO_WEB3_DRAINER` | 50 | 50/50 (100.00%) | 15 |
| `G12_FAKE_RECEIPT_AND_BEC` | 50 | 50/50 (100.00%) | 19 |
| `G13_3REGION_SLANG_OBFUSCATION` | 50 | 50/50 (100.00%) | 43 |
| `G14_PHISHING_URL_AND_VIETQR` | 50 | 50/50 (100.00%) | 46 |

## Multi-Provider AI Failover & `/ai-status` Security Verification

- **Failover Cascade Standardized:** `GEMINI_API_KEY` (`gemini-2.5-flash`) → `OPENAI_API_KEY` (`gpt-4o-mini`) → `ANTHROPIC_API_KEY` (`claude-3-5-haiku-latest`) → Internal ML/NLP + Zero-Miss Deterministic Engine.
- **Privacy & Safety Invariants Verified:** 100% prompts/notes pass `redactPiiForLlm()` before external LLM calls; 100% outputs pass `enforceRiskFloor()` so an LLM can never downgrade a deterministic/NLP block.
- **Zero-Secret Status Endpoints Verified:** Both `GET /api/v1/scam/ai-status` (:4002) and `GET /api/v1/defense/ai-status` (:4001) verified with sentinel env secrets to expose ONLY boolean `configured` flags, active model names, latency stats, and env setup guide — **0 bytes of API key or key prefix leaked**.
