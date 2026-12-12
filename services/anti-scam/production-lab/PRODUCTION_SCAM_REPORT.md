# PRODUCTION LAB — M3 ANTI-SCAM (:4002) 2,000-REQUEST SOAK BENCHMARK REPORT

- **Generated At:** 2026-12-12T07:00:52.572Z
- **Total Requests:** 2000 (Concurrency = 50)
- **Succeeded / Failed:** 2000 / 0 (**100.00% Success Rate**)
- **Wall Time:** 1632.0 ms
- **Sustained Throughput:** **1225.5 TPS (req/s)**
- **Latency:** Avg = `40.35 ms` | P50 = `39.81 ms` | **P95 = `55.04 ms`** | P99 = `82.93 ms` | Max = `121.65 ms`

## Per-Endpoint 2,000-Req Breakdown

| Endpoint | OK | Fail | Avg (ms) | P95 (ms) |
| :--- | ---: | ---: | ---: | ---: |
| `prod/analyze-audio-wav` | 200 | 0 | 44.99 | 56.07 |
| `prod/inspect-domain-live` | 200 | 0 | 42.53 | 56.46 |
| `prod/verify-ecommerce` | 200 | 0 | 39.04 | 56.10 |
| `analyze-url(SSRF)` | 200 | 0 | 38.10 | 55.64 |
| `omega/nlp-classify` | 200 | 0 | 40.23 | 55.20 |
| `analyze-email` | 200 | 0 | 38.59 | 54.71 |
| `analyze-crypto-scam` | 200 | 0 | 39.94 | 53.20 |
| `graph/investigate` | 200 | 0 | 41.00 | 54.37 |
| `openapi.json` | 200 | 0 | 39.54 | 50.24 |
| `prometheus/metrics` | 200 | 0 | 39.56 | 49.67 |
