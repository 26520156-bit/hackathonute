# VOICE & JOB SCAM GUARD (:4011) — VERIFICATION & SOAK BENCHMARK REPORT

- **Service:** `@hackathon/live-voice-job-guard` (Port `4011`, Pure TypeScript, 0 External Runtime Dependencies)
- **Test Date:** 2026-12-12T12:42:25.035Z
- **Assertions Passed:** **317 / 317** (100.00% PASS)
- **Legitimate VN Job False Positive Rate (60/60 Corpus):** **0.00% FPR** (0/60)
- **Human Voice WAV Deepfake False Positive Rate:** **0.00% FPR**

## 2,000-Request Sustained Concurrent Soak Benchmark (`concurrency = 50`)

| Metric | Verified Result |
| --- | --- |
| Total Requests | **2,000** |
| Successful (HTTP 2xx) | **2000 / 2000** (100.00%) |
| HTTP 5xx Errors | **0** (0.00%) |
| Elapsed Time | **7.79 s** |
| Throughput (TPS) | **256.7 req/s** |
| Average Latency | **193.92 ms** |
| P50 Latency | **180.95 ms** |
| P95 Latency | **320.26 ms** |
| P99 Latency | **412.84 ms** |

## Verified Capabilities
- **Dual Live Call Capture:** Mode A (`EXTERNAL_MIC` / `getUserMedia`) & Mode B (`INTERNAL_SYSTEM_AUDIO` / `getDisplayMedia` with explicit ALLOW/DENY modal) + 16-band Web Audio FFT Visualizer + `vi-VN` SpeechRecognition.
- **Audio Deepfake DSP:** Pure-TS RIFF/WAVE binary parser (Magic Bytes guard rejecting `.html`/`.exe` with 415) + Radix-2 Cooley-Tukey FFT detecting zero-noise silence floor, > 7.5 kHz Vocoder cutoff, ZCR variance & Pitch Jitter.
- **Streaming 5-Stage Psychological Escalation + BYOK AI Bridge:** Multi-turn memory per `sessionId`, Gemini/OpenAI/Anthropic BYOK via `X-AI-Api-Key` (verified 0% leak in responses & WAL), mandatory `redactPiiForLlm()` + `enforceRiskFloor()`.
- **12-Pattern Vietnamese Job Scam Engine:** Pure-TS TF-IDF + L2 Logistic Regression (160 labeled VN postings), 25-role Salary Anomaly Z-Score Classifier, MST 10/13-digit Mod-11 Checksum, 20-brand HR Domain Impersonation & Red Human Trafficking Alert (Hotline 111).
- **20-Layer Production Security:** OWASP Headers, strict CORS, Rate Limit 429, Payload Limit 413, Strict JSON Object 400, Crash-Safe SHA-256 WAL + Tamper Detection, OpenAPI 3.1 `/docs`, Prometheus `/metrics`, and 100% DOM ID HTML ↔ JS verified.
