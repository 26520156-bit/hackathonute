# HỒ SƠ ĐÁNH GIÁ TÁC ĐỘNG XỬ LÝ DỮ LIỆU CÁ NHÂN (DPIA)
## TUÂN THỦ ĐIỀU 24 & ĐIỀU 23 NGHỊ ĐỊNH 13/2023/NĐ-CP

- **Ngày cập nhật hồ sơ:** `2026-12-12T07:29:54.450Z`
- **Cơ quan tiếp nhận tham chiếu:** Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05 — Bộ Công An)
- **Cơ sở pháp lý:** Nghị định số 13/2023/NĐ-CP ngày 17/04/2023 của Chính phủ về Bảo vệ dữ liệu cá nhân.

## 1. Mô tả Luồng Xử lý & Nguyên tắc Tối thiểu hóa Dữ liệu (Điều 3 & Điều 17)

1. **PII-Redaction-First Gateway:** Mọi văn bản đầu vào (Prompt AI, tin nhắn kiểm tra lừa đảo, nhật ký SIEM, hồ sơ SOC) đi qua hàm `redactPiiForLlm()` (`shared/security-core/src/pii-masking.ts`) để ẩn danh CCCD 12 số, SĐT VN, Email, số thẻ, số tài khoản và API Key trước khi rời vùng tin cậy hoặc lưu WAL.
2. **AES-256-GCM PII Vault cách ly theo phiên:** Dữ liệu nhạy cảm tạm thời chỉ được mã hóa theo khóa phiên AES-256-GCM + Envelope KMS (`v1 -> v2 -> v3`); truy cập chéo phiên bị chặn ở tầng kiểm soát truy cập (HTTP 403).
3. **Chặn Shadow AI Egress:** Chặn mặc định lưu lượng gửi mã nguồn/dữ liệu cá nhân tới các nhà cung cấp AI chưa được phê duyệt.

## 2. Đánh giá Rủi ro & Biện pháp Giảm thiểu (Điều 24)

| Rủi ro Quyền riêng tư | Mức trước kiểm soát | Biện pháp Kỹ thuật Triển khai | Mức tồn dư |
| :--- | :---: | :--- | :---: |
| Lộ CCCD/SĐT/STK qua Prompt LLM | CAO | `redactPiiForLlm()` + DLP Firewall + Shadow AI Blocker | **THẤP** |
| Truy cập trái phép kho lưu trữ PII (IDOR) | CAO | AES-256-GCM Session Vault + Envelope KMS Rotation/Revocation | **THẤP** |
| Chậm thông báo vi phạm quá 72 giờ (Điều 23) | TRUNG BÌNH | SOAR Playbook PB-02 + Biểu mẫu 03 tự động đếm ngược 72h | **THẤP** |
| Sửa lén nhật ký truy xuất dữ liệu cá nhân | CAO | SHA-256 Hash Chain + Payload SHA-256 Seal + Ed25519 Attestation | **THẤP** |

## 3. Quy trình Ứng cứu & Thông báo 72 Giờ (Điều 23)

- Kích hoạt tự động qua **Playbook PB-02** hoặc API `POST /api/soc/compliance/decree13-notice` ngay khi SIEM phát hiện sự cố `PII_EXFIL` (`CORR-01`).
- Bằng chứng quét SAST toàn Monorepo: **0 bí mật thật bị lộ**, **0% raw PII** trong toàn bộ báo cáo xuất bản.
---

## Cryptographic Attestation & Offline Ed25519 Verification

- **Certificate ID:** `ED25519-CERT-6568911B`
- **Signing Algorithm:** `Ed25519` (Asymmetric PKI — zero external dependencies)
- **Signer Key ID / Fingerprint:** `ed25519-fd9251e4` / `d002ee630a479cd7200f750828ed1814`
- **Issued At:** `2026-12-12T07:29:54.453Z`
- **Payload SHA-256 Digest:** `f173d3f8e5c30725857538e8c3d29d63d5bfc6c120f350c1e22ead39fdbe7c32`
- **Ed25519 Signature (Base64):** `z22DWJGjj52U2ssfQmK3l/euG3Y/O1Zx2fZbuzxXIZOIB850VKfm/voMS10TrGjEWExEGictS5DcE0UaM6ClDQ==`
- **PII Safety Invariant:** Scanned via `redactPiiForLlm()` + verified **0% raw PII** before cryptographic signing.

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAxIghGE4RFjRp+wfN6RQPG33fUrt63ZVwdUxrEUuY2Rs=
-----END PUBLIC KEY-----
```
