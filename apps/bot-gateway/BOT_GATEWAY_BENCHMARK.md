# @hackathon/bot-gateway — 1,000-Message Concurrent Benchmark Report

- **Generated:** 2026-12-12T06:55:49.975Z
- **Workload:** 1,000 mixed signed webhook messages (Telegram Secret Token + Zalo OA v3 SHA-256 + Slack HMAC-SHA256)
- **Concurrency:** 50 parallel workers
- **Success Rate:** 1000/1000 (100.00%)
- **Total Duration:** 333.4 ms
- **Throughput:** **2999 messages/sec**
- **Avg Latency:** 16.24 ms
- **P50 Latency:** 14.64 ms
- **P95 Latency:** 35.13 ms
- **P99 Latency:** 46.92 ms
- **Total Assertions Verified:** 182/182

## Security Invariants Verified
- Constant-time authentication (`timingSafeStringEqual`) across Telegram, Zalo OA v3, and Slack HMAC-SHA256
- Slack 5-minute Anti-Replay Timestamp Protection
- Magic Bytes Upload Validation blocking spoofed PE/EXE, SVG XSS, HTML, and Shell Scripts
- Family Guardian Hub Atomic Persistence (ND 13/2023 PII-hashed storage) + Crash-Recovery + Live SSE Cascade
- OWASP Security Headers, JSON Object Enforcement, Prototype Pollution Stripping, 413 Payload Limit & 429 Rate Limit