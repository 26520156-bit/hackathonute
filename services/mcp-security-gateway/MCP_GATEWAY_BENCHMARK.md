# MCP Security Gateway (:4006) — Verification & 1,500-Request Soak Report

- **Generated:** 2026-12-12T07:23:50.995Z
- **Assertions Passed:** **181/181 (100%)**
- **Transports Verified:** Streamable HTTP (`POST /mcp`) + Real STDIO Pipe CLI (`child_process.spawn`)

## 1,500-Request Sustained Soak Benchmark (concurrency=50)

| Metric | Result | Status |
| :--- | ---: | :---: |
| Total Requests | 1,500 | PASS |
| Concurrency | 50 | PASS |
| Wall Time | 2.81 s | PASS |
| **Throughput (TPS)** | **533.4 req/s** | PASS |
| Latency Avg | 93.01 ms | PASS |
| Latency P50 | 88.89 ms | PASS |
| Latency P95 | 132.40 ms | PASS |
| Latency P99 | 155.51 ms | PASS |
| HTTP 5xx Errors | 0 | PASS |
| RSS Memory | 209.5 MB (Heap Δ 12.17 MB) | PASS |
| SHA-256 Audit Chain | `ok=true` (786 entries) | PASS |
