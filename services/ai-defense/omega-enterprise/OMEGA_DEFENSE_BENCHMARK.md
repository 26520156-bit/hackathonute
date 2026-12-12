# OMEGA AI DEFENSE GATEWAY (:4001) — MARATHON & 1,000-REQUEST SOAK BENCHMARK

- **Generated At:** 2026-12-12T05:04:16.922Z
- **Owner:** M2 (Nhân) — Branch `feat/m2-ai-defense`
- **Engine Mode:** Pure-TypeScript Zero-Dependency ML + Deterministic Defense-in-Depth (100% Offline-Resilient)

## 1. Pure-TypeScript ML Prompt Injection Classifier (No-Regex)

| Metric | Value |
| :--- | :--- |
| Algorithm | Char 3–5-gram + Word Bi-gram TF-IDF + L2-Regularized Logistic Regression (Nesterov GD) |
| Bilingual Corpus (VI–EN) | **240 samples** (140 Attacks / 100 Hard Benign) |
| Vocabulary Size | 3857 features |
| Startup Training Time | **88.86 ms** (75 epochs, L2 λ=0.0005) |
| Training Accuracy | **100.00%** (Final Loss: 0.265) |
| Unseen Zero-Day Attack Recall | **60/60 (100.00%)** (60/60 caught purely by ML with 0 baseline regex matches) |
| Hard Benign False Positive Rate (FPR) | **0.00% (0/50)** |

## 2. Adversarial Marathon Test Suite (152/152 PASS)

| Suite Category | Cases | Status |
| :--- | :---: | :---: |
| Novel Non-Regex Prompt Injections (Bilingual EN–VI) | 60 | PASS (100%) |
| Hard Benign Academic / Banking / Coding Prompts | 50 | PASS (0.00% FPR) |
| Model Supply-Chain (PyTorch Pickle Proto 0/4 RCE, Jinja2 SSTI, CycloneDX AI-BOM) | 15 | PASS (100%) |
| 64-bit SimHash Clustering, CEF/OCSF/Sigma SIEM & Multi-Tenant scrypt RBAC | 15 | PASS (100%) |
| Live HTTP OpenAPI 3.1.0, Interactive `/docs` Portal, Omega Routes & SDK | 12 | PASS (100%) |
| **Total Marathon Suite** | **152** | **152/152 PASS** |

## 3. 1,000-Request Sustained Soak Benchmark (Concurrency = 50)

- **Total Requests:** 1000 (**1000 Succeeded, 0 Failed — 100.0% Availability**)
- **Wall-Clock Time:** 1322.8 ms
- **Sustained Throughput:** **755.9 req/s (TPS)**
- **End-to-End Latency:** Avg = **65.72 ms** | P50 = **57 ms** | P95 = **121.08 ms** | P99 = **159.32 ms**

| Endpoint Workload | Reqs | Avg | P50 | P95 | P99 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `omega/ml-classify (Pure-TS TF-IDF+LogReg)` | 125 | 66.20 ms | 57.13 ms | 118.98 ms | 159.84 ms |
| `omega/scan-model-artifact (Pickle+AI-BOM)` | 125 | 66.30 ms | 57.91 ms | 123.28 ms | 160.24 ms |
| `omega/simhash-cluster (64-bit SimHash)` | 125 | 65.51 ms | 57.88 ms | 117.53 ms | 155.29 ms |
| `scan-document (DLP 16-Class + Luhn)` | 125 | 65.58 ms | 57.4 ms | 116.89 ms | 156.06 ms |
| `inspect-agent-handoff (Multi-Agent+HMAC)` | 125 | 65.39 ms | 56.8 ms | 121.87 ms | 156.67 ms |
| `tokenize-pii (AES-256-GCM Vault)` | 125 | 65.39 ms | 56.93 ms | 121.08 ms | 157.84 ms |
| `v1/chat/completions (OpenAI Proxy)` | 125 | 65.71 ms | 57 ms | 120.01 ms | 158.69 ms |
| `inspect-tool-call (OWASP LLM06 Guard)` | 125 | 65.67 ms | 56.83 ms | 119.12 ms | 159.32 ms |
