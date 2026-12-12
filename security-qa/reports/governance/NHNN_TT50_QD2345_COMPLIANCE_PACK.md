# HỒ SƠ BẰNG CHỨNG KỸ THUẬT TUÂN THỦ NGÂN HÀNG NHÀ NƯỚC
## QUYẾT ĐỊNH 2345/QĐ-NHNN & THÔNG TƯ 50/2024/TT-NHNN

- **Ngày lập hồ sơ:** `2026-12-12T07:29:54.450Z`
- **Phạm vi hệ thống:** Anti-Scam Engine (`:4002`), Bot Gateway Family Guardian (`:4003`), Web Dashboard (`:3000`), SOC Ops & SIEM (`:4004`).

## 1. Bảng Đối chiếu Điều khoản Pháp lý & Kiểm chứng Kỹ thuật

| Yêu cầu NHNN (QĐ 2345 / TT50/2024) | Năng lực Kỹ thuật trong Monorepo | Bằng chứng Kiểm định Sống |
| :--- | :--- | :--- |
| Xác thực sinh trắc học C06 (>10tr/lần, >20tr/ngày) | 7-Factor Transaction Risk Engine + chống chia nhỏ Smurfing (`< 10tr` liên tiếp) | Live Pentest **100% PASS** + CEP `CORR-02` |
| Phòng chống mã độc chiếm quyền thiết bị di động | Bộ phân tích chuỗi lây nhiễm VNeID `.APK` (Accessibility + READ_SMS + Overlay) + SOAR `PB-07` | Red-Team & Live Pentest **100% PASS** |
| Phát hiện giả mạo sinh trắc học / giọng nói Deepfake | Pure-TS WAV Deepfake FFT DSP (`audio-deepfake-dsp.ts`) + Deepfake Call Shield | CEP `CORR-06` + Anti-Scam Suite **PASS** |
| Chống tài khoản rác / mạng lưới rửa tiền Mule | Đồ thị phát hiện Mule Ring 3-Hop + xuất chỉ báo liên ngân hàng STIX 2.1 (`PB-03`) | Live E2E **147/147 PASS** |
| Bảo vệ khách hàng yếu thế & khóa khẩn cấp giao dịch | Family Guardian 24h Panic-Lock + Escrow PIN Guard + Haversine Impossible Travel | CEP `CORR-03` & `CORR-10` **VERIFIED** |
| Tính liên tục dịch vụ & Lưu trữ nhật ký >= 1 năm | Chaos Local Fallback (<5ms, 0ms downtime), DR Backup/Restore (RPO=0s), Terraform 365d KMS Logs | Chaos **338/338** · IaC **100%** |

## 2. Kết quả Kiểm định Sẵn sàng Giao dịch Ngân hàng Số

- **Khả năng chịu tải (2,000-Req Soak):** **736.36 TPS**, độ trễ P95 **174.43ms**, tỷ lệ lỗi 5xx **0.00%**.
- **Chống sập dịch vụ (Chaos Fuzzing):** **338/338** payload độc hại không gây lỗi 500 (**0** DoS advisory tồn đọng).
- **An toàn chuỗi cung ứng (CycloneDX 1.5 SBOM):** **38 thành phần**, **0 lỗ hổng CVE**.
---

## Cryptographic Attestation & Offline Ed25519 Verification

- **Certificate ID:** `ED25519-CERT-EADD3383`
- **Signing Algorithm:** `Ed25519` (Asymmetric PKI — zero external dependencies)
- **Signer Key ID / Fingerprint:** `ed25519-fd9251e4` / `d002ee630a479cd7200f750828ed1814`
- **Issued At:** `2026-12-12T07:29:54.456Z`
- **Payload SHA-256 Digest:** `ac0580eaf52253e7817c5224f96d21e2715b79ab8496ee3785a2313c37e2794a`
- **Ed25519 Signature (Base64):** `8ify2aR/TVdhecftmEGTBKOy/1Z4WcGDf5RPZsW0TAQINYO4PIriMqt3aN0zmf/L3+a0yFHIwTWPOIzABUezDg==`
- **PII Safety Invariant:** Scanned via `redactPiiForLlm()` + verified **0% raw PII** before cryptographic signing.

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAxIghGE4RFjRp+wfN6RQPG33fUrt63ZVwdUxrEUuY2Rs=
-----END PUBLIC KEY-----
```
