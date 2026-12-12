# Anti-Scam Forensics v2 (:4002) — PDF Summons & 63-Province CCCD Marathon Benchmark

- **Generated:** 2026-12-12T07:29:03.638Z
- **Assertions:** 171 PASSED / 0 FAILED (0% False Positives)
- **Endpoints:** `POST /api/v1/scam/v2/analyze-pdf-document`, `POST /api/v1/scam/v2/verify-cccd-logic`

## 1,500-Request Sustained Soak Benchmark (Concurrency = 50)

| Metric | Result |
| --- | --- |
| Total Requests | 1500 |
| Concurrency | 50 |
| HTTP 200 OK | 1500 / 1500 (100.00%) |
| Total Duration | 750.8 ms |
| Sustained Throughput | **1998 TPS** |
| Avg Latency | 24.59 ms |
| P50 Latency | 23.37 ms |
| P95 Latency | 33.51 ms |
| P99 Latency | 35.29 ms |

## Forensic Guarantees Verified
- **Binary PDF Forensics (Pure Node, 0 Deps):** Detects `%PDF-` Magic Byte spoofing (HTTP 415), Canva/Photoshop/iLovePDF/SmallPDF/Foxit/Word Online metadata (literal + UTF-16BE hex), `%%EOF`/`xref` incremental revision tampering, FlateDecode compressed text coercion, and PKCS#7 `/ByteRange` + `/SubFilter /adbe.pkcs7.detached` signatures.
- **63-Province CCCD Validator (Zero-Storage Decree 13):** Verifies all 63 official codes (`001`–`096`), century+gender digit (`0`–`9`), birth year & province cross-checks; mathematically verified raw 12-digit CCCD NEVER appears in any response, log, or audit trail.
