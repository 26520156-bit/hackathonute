# @hackathon/bot-gateway V2.0 — 1,000-Message Concurrent Benchmark Report

- **Generated:** 2026-12-12T17:52:08.212Z
- **Workload:** 1,000 mixed signed multi-channel requests (Telegram + Zalo OA v3 + Meta Messenger X-Hub-Signature-256 + Telco Fake BTS SMS + Slack HMAC-SHA256)
- **Concurrency:** 50 parallel workers
- **Success Rate:** 1000/1000 (100.00%)
- **Total Duration:** 811.8 ms
- **Throughput:** **1232 messages/sec**
- **Avg Latency:** 39.72 ms
- **P50 Latency:** 31.60 ms
- **P95 Latency:** 97.44 ms
- **P99 Latency:** 138.88 ms
- **Total Assertions Verified:** 255/255

## Security & V2.0 Invariants Verified
- Constant-time authentication (`timingSafeStringEqual`) across Telegram, Zalo OA v3, Meta Messenger (`X-Hub-Signature-256`), and Slack HMAC-SHA256
- Carrier Telco Fake BTS Brandname Spoofing Guard (`DROP_AT_CARRIER` / `DELIVER_CLEAN`) for Viettel / VNPT / MobiFone
- Telegram `.wav` Deepfake Audio Forensics with strict `RIFF....WAVE` Magic Bytes enforcement (blocks PE/ELF/SVG/HTML/JPEG spoofs)
- Async CircuitBreaker SOC Control Plane (`:4004`) Escalation + Prometheus `GET /metrics` + Atomic Disk Metrics Cache
- Family Guardian Hub Atomic Persistence (ND 13/2023 PII-hashed storage) + Crash-Recovery + Live SSE Cascade