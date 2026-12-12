# @hackathon/merchant-pos-shield (:4008) — 2,500-Request Sustained Soak Benchmark

- **Generated At:** 2026-12-12T20:36:27.464Z
- **Assertions Verified:** 257 / 257
- **Total Sustained Requests:** 2,500 (Concurrency: 50)
- **Success Rate (2xx):** 2500/2500 (100.00%) · **5xx Errors:** 0 (0.00%)
- **Sustained Throughput:** **671 req/s**
- **Avg Latency:** 73.81 ms
- **P50 Latency:** 70.57 ms
- **P95 Latency:** 94.11 ms
- **P99 Latency:** 170.19 ms
- **Process RSS Memory:** 168.4 MB
- **Static UI & Widget Integrity:** 0 broken HTML IDs (59 verified), 0 JS syntax errors (pos-app.js + vietshield-widget.js)

## Verified Commercial & Security Guarantees
- EMVCo NAPAS VietQR (`A000000727`) + CRC-16-CCITT (`0x1021`) + Pure-TS ISO/IEC 18004 SVG QR Matrix across all 15 Vietnamese banks
- Owner PIN `crypto.scryptSync` + 3-attempt Brute-Force Lockout (`423`) + Standee QR Sticker Hijack Detection (`STANDEE_STICKER_HIJACK`)
- SePay / Casso / Generic IPN constant-time HMAC-SHA256 (`timingSafeEqual`) + 5-min anti-drift (`401`) + Crash-Safe WAL Idempotency (`409`)
- All 5 Vietnamese POS Fraud Defenses (Fake Photoshop Bill, Short-Pay Missing Zero, Replayed Receipt, Refund Trap Hold, Spoofed Magic Bytes `415`)
- Tamper-Evident SHA-256 Hash-Chain + WAL Crash-Recovery + Shadow DOM 1-line SME Widget
