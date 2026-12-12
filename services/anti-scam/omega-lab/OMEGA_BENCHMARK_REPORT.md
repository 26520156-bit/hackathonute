# OMEGA LAB — 1,000-REQUEST SUSTAINED SOAK BENCHMARK REPORT (M3 :4002)

- **Generated At:** 2026-12-12T05:00:14.272Z
- **Total Requests:** 1000 (Concurrency = 50)
- **Succeeded / Failed:** 1000 / 0 (**100.00% Success Rate**)
- **Wall Time:** 552.7 ms
- **Sustained Throughput:** **1809.3 TPS (req/s)**
- **Latency:** Avg = `26.70 ms` | P50 = `24.46 ms` | **P95 = `42.55 ms`** | P99 = `65.92 ms` | Max = `69.96 ms`

## Per-Endpoint Soak Breakdown

| Endpoint | OK | Fail | Avg (ms) | P95 (ms) |
| :--- | ---: | ---: | ---: | ---: |
| `omega/nlp-classify` | 100 | 0 | 26.83 | 41.31 |
| `omega/binary-forensics` | 100 | 0 | 27.13 | 54.19 |
| `omega/stix-bundle` | 100 | 0 | 25.83 | 37.49 |
| `omega/dojo/scenarios` | 100 | 0 | 25.89 | 38.18 |
| `analyze-message` | 100 | 0 | 26.87 | 54.17 |
| `analyze-url` | 100 | 0 | 26.87 | 54.32 |
| `analyze-email` | 100 | 0 | 26.90 | 55.09 |
| `analyze-html-dom` | 100 | 0 | 26.90 | 55.85 |
| `analyze-crypto-scam` | 100 | 0 | 26.87 | 54.92 |
| `graph/investigate` | 100 | 0 | 26.88 | 54.42 |
