# SOC Ops Platform (:4004) — 1,000-Event Concurrent Ingestion Benchmark

- **Generated At:** `2026-12-12T07:05:47.937Z`
- **Target Service:** `security-qa/soc-ops-platform/server.ts` (Crash-Safe JSONL WAL + SHA-256 Audit Chain + PII Redaction)
- **Workload:** 1000 concurrent `POST /api/soc/cases` events (`concurrency = 50`)

## 1. Throughput & Reliability

| Metric | Value | Gate |
| --- | --- | --- |
| Total Events Sent | **1000** | 1,000 |
| HTTP 201 Created | **1000 / 1000** (100.00%) | 100% PASS |
| HTTP 5xx Server Errors | **0** (0.00%) | 0% PASS |
| Total Wall Duration | **1305.7 ms** | — |
| Throughput (TPS) | **765.87 events/sec** | > 50 events/s |
| SHA-256 Audit Chain Integrity | **100% VERIFIED** (1000 entries) | 100% VERIFIED |
| Audit Chain Head Hash | `073387808b199d7212058ec90495fe13e6688e79be171a895e4e6b5bde735ae5` | Valid SHA-256 |

## 2. Latency Distribution (ms)

| Avg | P50 | P90 | P95 | P99 | Max |
| --- | --- | --- | --- | --- | --- |
| 65.12 ms | 62.04 ms | 79.07 ms | 87.12 ms | 103.52 ms | 109.23 ms |

## 3. Memory Footprint During 1,000-Event Burst

| Metric | Before Burst | After Burst | Delta |
| --- | --- | --- | --- |
| RSS | 89.77 MB | 161.39 MB | 71.62 MB |
| Heap Used | 18.34 MB | 47.09 MB | 28.75 MB |

> **Verification Note:** Every ingested event ran full `redactPiiForLlm()` sanitization, synchronous append-only WAL persistence (`soc-cases.jsonl`), and chained SHA-256 sealing with zero dropped events and zero 5xx errors.
