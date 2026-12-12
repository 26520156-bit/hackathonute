# MCP Security Gateway (:4006) — Verification & 1,500-Request Soak Report

- **Generated:** 2026-12-12T17:38:32.967Z
- **Assertions Passed:** **193/193 (100%)**
- **Transports Verified:** Streamable HTTP (`POST /mcp`) + Real STDIO Pipe CLI (`child_process.spawn`)

## 1,500-Request Sustained Soak Benchmark (concurrency=50)

| Metric | Result | Status |
| :--- | ---: | :---: |
| Total Requests | 1,500 | PASS |
| Concurrency | 50 | PASS |
| Wall Time | 2.40 s | PASS |
| **Throughput (TPS)** | **624.1 req/s** | PASS |
| Latency Avg | 79.41 ms | PASS |
| Latency P50 | 79.31 ms | PASS |
| Latency P95 | 99.32 ms | PASS |
| Latency P99 | 102.93 ms | PASS |
| HTTP 5xx Errors | 0 | PASS |
| RSS Memory | 189.0 MB (Heap Δ 37.32 MB) | PASS |
| SHA-256 Audit Chain | `ok=true` (786 entries) | PASS |
