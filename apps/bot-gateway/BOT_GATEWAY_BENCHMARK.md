# @hackathon/bot-gateway V2.0 — 1,000-Message Concurrent Benchmark Report

- **Generated:** 2026-12-12T20:36:40.714Z
- **Workload:** 1,000 mixed signed multi-channel requests (Telegram + Zalo OA v3 + Meta Messenger X-Hub-Signature-256 + Telco Fake BTS SMS + Slack HMAC-SHA256)
- **Concurrency:** 50 parallel workers
- **Success Rate:** 1000/1000 (100.00%)
- **Total Duration:** 852.7 ms
- **Throughput:** **1173 messages/sec**
- **Avg Latency:** 41.63 ms
- **P50 Latency:** 39.61 ms
- **P95 Latency:** 59.70 ms
- **P99 Latency:** 85.73 ms
- **Total Assertions Verified:** 250/250

## Security & V2.0 Invariants Verified
- Constant-time authentication (`timingSafeStringEqual`) across Telegram, Zalo OA v3, Meta Messenger (`X-Hub-Signature-256`), and Slack HMAC-SHA256
- Carrier Telco Fake BTS Brandname Spoofing Guard (`DROP_AT_CARRIER` / `DELIVER_CLEAN`) for Viettel / VNPT / MobiFone
- Telegram `.wav` Deepfake Audio Forensics with strict `RIFF....WAVE` Magic Bytes enforcement (blocks PE/ELF/SVG/HTML/JPEG spoofs)
- Async CircuitBreaker SOC Control Plane (`:4004`) Escalation + Prometheus `GET /metrics` + Atomic Disk Metrics Cache
- Family Guardian Hub Atomic Persistence (ND 13/2023 PII-hashed storage) + Crash-Recovery + Live SSE Cascade