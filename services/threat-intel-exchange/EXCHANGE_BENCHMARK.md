# National OASIS TAXII 2.1 Threat Exchange (:4007) — Marathon Benchmark Report

- **Generated:** 2026-12-12T08:04:16.064Z
- **Assertions:** 306 PASSED / 0 FAILED
- **Protocol:** OASIS TAXII 2.1 (`application/taxii+json;version=2.1`) + STIX 2.1
- **Seed Corpus:** 124 Vietnam 2026 indicators across 4 collections (Decree 13 hashed/simulated)

## 1,000-Request Sustained Soak Benchmark (Concurrency = 50)

| Metric | Result |
| --- | --- |
| Total Requests | 1000 |
| Concurrency | 50 |
| HTTP 200 OK | 1000 / 1000 (100.00%) |
| Total Duration | 402 ms |
| Sustained Throughput | **2487.4 TPS** |
| Avg Latency | 19.85 ms |
| P50 Latency | 18.95 ms |
| P95 Latency | 34.65 ms |
| P99 Latency | 41.58 ms |

## Security & Consensus Guarantees Verified
- **Byzantine Weighted Quorum:** Single compromised org cannot confirm; duplicate org votes cannot inflate weight.
- **Official Whitelist Immunity:** 10/10 Vietnamese bank & government domains (`vietcombank.com.vn`, `vneid.gov.vn`, `bocongan.gov.vn`, etc.) hard-blocked with HTTP 403.
- **30-Day Exponential Time-Decay & Dispute Appeal:** Verified mathematical half-life + SHA-256 tamper-evident unblock chain.
- **Crash-Safe WAL:** Replayed all valid records and safely skipped truncated crash lines.
- **Webhook Fan-Out:** Verified `X-Exchange-Signature` HMAC-SHA256, exponential retry backoff, and Dead Letter Queue (DLQ).
- **5-Format Exports:** Verified `stix`, `csv`, `nginx-deny`, `dns-rpz`, and `cloudflare-waf`.
