# VietShield Screen Guardian (:4012) — Automated Self-Test & 2,000-Req Soak Benchmark

- **Generated At:** 2026-12-12T20:36:17.638Z
- **Assertions Passed:** **318 / 318** (100% PASS)
- **Soak Requests:** 2,000 (Concurrency: 50)
- **Success Rate:** 2000/2000 (100.00%) · **5xx Errors:** 0
- **Sustained Throughput:** **873 req/s**
- **Latency Avg / P50 / P95 / P99:** 56.60ms / 52.55ms / 76.99ms / 99.44ms
- **Harness RSS Memory:** 164.1 MB
- **HTML-ID <-> JS Integrity:** 0 broken IDs (124 verified across 3 JS files), 0 JS syntax errors
- **Zero-Plaintext WAL Privacy Audit:** PASS (0 raw PINs, 0 raw CCCD/Phone/Email, 0 raw face images on disk)
- **WAL Crash-Recovery Across Restart:** PASS (SHA-256 chain intact, Face template + scrypt PIN + Revoked tokens preserved)

## Verified Security & Biometric Flows
1. **Zero-Stealth Explicit Consent Ledger (ALLOW / DENY / Instant Revoke):** Short-lived 30-min HMAC tokens, scope isolation, instant 403 block on DENY or revoke.
2. **Live Screen Vision & PII 2-Step Shield:** Magic-bytes 415 hardening (.svg/.html/.exe/.sh/.pdf blocked), pure-TS JPEG/PNG dimension & CV analysis, Law 91/2025 PII redaction, Risk Floor, 2-step confirmation + Face/PIN unlock gate.
3. **Mobile 64-D Face Biometrics + Anti-Photo Liveness:** 3-frame micro-motion check blocks `STATIC_PHOTO_SPOOF` (403), Cosine >= 0.86 passes owner & blocks stranger (`FACE_MISMATCH`), zero raw images stored.
4. **Desktop 6-Digit scrypt PIN + Secure Recovery:** `crypto.scryptSync` + 16-byte random salt per field, `timingSafeEqual`, 5-min brute-force lock after 3 wrong attempts (`HTTP 423`), constant-time 5-field personal-info recovery with zero enumeration oracle.
5. **Opt-In Local Host Companion Agent:** 6-digit single-use pairing code (TTL 5m), verified real CLI execution (`--demo`), local PII pre-redaction, instant emergency disconnect.
