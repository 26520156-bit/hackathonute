# SOC Ops Platform (:4004) — 1,000-Event Concurrent Ingestion Benchmark

- **Generated At:** `2026-12-12T07:30:01.617Z`
- **Target Service:** `security-qa/soc-ops-platform/server.ts` (Crash-Safe JSONL WAL + SHA-256 Audit Chain + PII Redaction)
- **Workload:** 1000 concurrent `POST /api/soc/cases` events (`concurrency = 50`)

## 1. Throughput & Reliability

| Metric | Value | Gate |
| --- | --- | --- |
| Total Events Sent | **1000** | 1,000 |
| HTTP 201 Created | **1000 / 1000** (100.00%) | 100% PASS |
| HTTP 5xx Server Errors | **0** (0.00%) | 0% PASS |
| Total Wall Duration | **1307.7 ms** | — |
| Throughput (TPS) | **764.69 events/sec** | > 50 events/s |
| SHA-256 Audit Chain Integrity | **100% VERIFIED** (1000 entries) | 100% VERIFIED |
| Audit Chain Head Hash | `35db54dc5eac394478a296aa48012167b7aa6bb240cfa9428591b82dd1270000` | Valid SHA-256 |

## 2. Latency Distribution (ms)

| Avg | P50 | P90 | P95 | P99 | Max |
| --- | --- | --- | --- | --- | --- |
| 65.22 ms | 63.49 ms | 86.03 ms | 89.04 ms | 99.31 ms | 103.03 ms |

## 3. Memory Footprint During 1,000-Event Burst

| Metric | Before Burst | After Burst | Delta |
| --- | --- | --- | --- |
| RSS | 78.39 MB | 149.38 MB | 70.99 MB |
| Heap Used | 19.02 MB | 47.92 MB | 28.90 MB |

> **Verification Note:** Every ingested event ran full `redactPiiForLlm()` sanitization, synchronous append-only WAL persistence (`soc-cases.jsonl`), and chained SHA-256 sealing with zero dropped events and zero 5xx errors.
