# Anti-Scam Forensics v2 (:4002) — PDF Summons & 63-Province CCCD Marathon Benchmark

- **Generated:** 2026-12-12T08:04:11.897Z
- **Assertions:** 261 PASSED / 0 FAILED (0% False Positives)
- **Endpoints:** `POST /api/v1/scam/v2/analyze-pdf-document`, `POST /api/v1/scam/v2/verify-cccd-logic`

## 1,500-Request Sustained Soak Benchmark (Concurrency = 50)

| Metric | Result |
| --- | --- |
| Total Requests | 1500 |
| Concurrency | 50 |
| HTTP 200 OK | 1500 / 1500 (100.00%) |
| Total Duration | 715.7 ms |
| Sustained Throughput | **2095.8 TPS** |
| Avg Latency | 23.46 ms |
| P50 Latency | 22.49 ms |
| P95 Latency | 27.78 ms |
| P99 Latency | 31.9 ms |

## Forensic Guarantees Verified
- **Binary PDF Forensics (Pure Node, 0 Deps):** Detects `%PDF-` Magic Byte spoofing (HTTP 415), Canva/Photoshop/iLovePDF/SmallPDF/Foxit/Word Online metadata (literal + UTF-16BE hex), `%%EOF`/`xref` incremental revision tampering, FlateDecode compressed text coercion, and PKCS#7 `/ByteRange` + `/SubFilter /adbe.pkcs7.detached` signatures.
- **63-Province CCCD Validator (Zero-Storage Decree 13):** Verifies all 63 official codes (`001`–`096`), century+gender digit (`0`–`9`), birth year & province cross-checks; mathematically verified raw 12-digit CCCD NEVER appears in any response, log, or audit trail.
