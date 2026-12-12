# FULLSTACK 2,000-REQUEST SOAK & MEMORY-LEAK PROFILER REPORT

- **Generated At:** `2026-12-12T05:07:42.804Z`
- **Owner:** Máy 5 (Kha — Principal Offensive Security & DevSecOps)
- **Benchmark Cluster:** M2 `127.0.0.1:4121` | M3 `127.0.0.1:4122` | M4 `127.0.0.1:3120`
- **Workload:** **2000 mixed live HTTP requests** @ **concurrency = 50**

## Executive Performance & Stability Scorecard

| Metric | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Total Requests Executed** | **2000** (2000 HTTP 2xx) | 2,000 | PASS |
| **Sustained Throughput (TPS)** | **736.36 req/sec** (2.72s) | >= 100 TPS | PASS |
| **HTTP 5xx Error Rate** | **0 (0.00%)** | 0.00% | PASS |
| **Network / Timeout Errors** | **0** | 0 | PASS |
| **Overall P50 / P95 / P99 Latency** | **49.5 ms / 174.43 ms / 215.73 ms** | P95 < 100ms | WARN |
| **Memory Leak Stability (Post-Soak RSS Delta)** | **M2 +11.02 MB · M3 +19.56 MB · M4 +30.04 MB** | < +120 MB / svc | NO LEAK |

## Latency Breakdown by Microservice (ms)

| Service | Reqs | 2xx | 5xx | Min | Avg | P50 | P90 | P95 | P99 | Max |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `M2-AI-DEFENSE` | 700 | 700 | 0 | 5.57 | 64.84 | 48.36 | 144.84 | 166.33 | 202.3 | 216.83 |
| `M3-ANTI-SCAM` | 700 | 700 | 0 | 18.23 | 68.25 | 50.54 | 142.64 | 178.7 | 212.23 | 265.72 |
| `M4-WEB-DASHBOARD` | 600 | 600 | 0 | 14.23 | 69.02 | 49.61 | 147.31 | 176.93 | 227.28 | 305.97 |

## Latency Distribution Histogram

| Latency Bucket | Requests | Share | Visual Distribution |
| :--- | :---: | :---: | :--- |
| `< 5 ms` | 0 | 0.00% | `#` |
| `5 - 15 ms` | 11 | 0.55% | `#` |
| `15 - 30 ms` | 239 | 11.95% | `#####` |
| `30 - 50 ms` | 769 | 38.45% | `###############` |
| `50 - 100 ms` | 609 | 30.45% | `############` |
| `>= 100 ms` | 372 | 18.60% | `#######` |

## RAM / Heap Soak Timeline (Memory Leak Proof)

| Stage | Reqs Done | M2 RSS | M3 RSS | M4 RSS | Runner RSS | Runner HeapUsed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. Baseline (Pre-Load) | 0 | 62.57 MB | 59.07 MB | 62.3 MB | 73.86 MB | 13.65 MB |
| Mid-Load (500 reqs) | 500 | 67.09 MB | 72.72 MB | 81.62 MB | 112.05 MB | 34.1 MB |
| Mid-Load (1000 reqs) | 1000 | 71.22 MB | 78.16 MB | 89.23 MB | 121.87 MB | 35.18 MB |
| Mid-Load (1500 reqs) | 1500 | 73.53 MB | 78.57 MB | 91.75 MB | 148.25 MB | 40.13 MB |
| 5. Peak Post-Load (2,000 reqs) | 2000 | 73.54 MB | 78.63 MB | 92.3 MB | 158.07 MB | 60.11 MB |
| 6. Post-Cooldown (+1s) | 2000 | 73.59 MB | 78.63 MB | 92.34 MB | 157.68 MB | 60.5 MB |
