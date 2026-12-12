# BẢNG TUYÊN BỐ ÁP DỤNG (STATEMENT OF APPLICABILITY — SoA)
## ISO/IEC 27001:2022 ANNEX A & NIST AI RISK MANAGEMENT FRAMEWORK 1.0

- **Ngày ban hành SoA:** `2026-12-12T07:29:54.450Z`
- **Phạm vi ISMS:** Toàn bộ Monorepo AI Defense & Anti-Scam (5 phân vùng kỹ thuật, 7+ cổng microservice, hạ tầng Terraform/Docker/K8s).

## 1. Bảng Tuyên bố Áp dụng ISO/IEC 27001:2022 Annex A

| Mã Điều khiển | Tên Điều khiển Annex A | Áp dụng | Trạng thái Triển khai | Bằng chứng Xác minh |
| :--- | :--- | :---: | :---: | :--- |
| `A.5.24–A.5.26` | Quản trị & Ứng cứu Sự cố ATTT | Có | **Implemented** | SOC Case Manager WAL + 8 SOAR Playbooks + 12 CEP Rules |
| `A.5.30` | Sẵn sàng ICT cho Liên tục Kinh doanh | Có | **Implemented** | Automated DR Backup/Restore Drill (100% SHA-256, RPO=0s) |
| `A.5.31` | Tuân thủ Yêu cầu Pháp lý & Quy định | Có | **Implemented** | Decree 13 Form 03 72h + DPIA + NHNN QĐ 2345/TT50 Pack |
| `A.8.9` | Quản trị Cấu hình Hạ tầng An toàn | Có | **Implemented** | IaC Checkov Validator **60/60 (100%)** · CIS Docker **91.18%** |
| `A.8.11` | Che mờ Dữ liệu (Data Masking) | Có | **Implemented** | `redactPiiForLlm()` trên 100% LLM/SIEM/SOC/Governance |
| `A.8.15–A.8.16` | Ghi nhật ký Chống sửa lén & Giám sát | Có | **Implemented** | SHA-256 Hash Chain + Payload Hash + Multi-Service SIEM CEP |
| `A.8.20–A.8.22` | An ninh Mạng & Phân vùng Zero-Trust | Có | **Implemented** | Terraform Private Subnets + K8s NetworkPolicy IMDS Block + CF WAF |
| `A.8.24` | Sử dụng Mật mã học (Cryptography) | Có | **Implemented** | Envelope KMS (KEK->DEK AES-256-GCM Rotation) + Ed25519 PKI |
| `A.8.28` | Lập trình An toàn & Kiểm thử Bảo mật | Có | **Implemented** | SAST **0 leaks / 0 ReDoS** · SBOM **0 CVEs** · ASVS **84.38%** |

## 2. Đánh giá Trưởng thành NIST AI RMF 1.0 (Govern · Map · Measure · Manage)

| Chức năng NIST AI RMF | Mức trưởng thành (1–5) | Năng lực Kỹ thuật & Kiểm chứng Thực tế |
| :--- | :---: | :--- |
| **GOVERN** | **5 / 5** | Pre-Demo Gate, Ed25519 Signed Governance Pack, SBOM (38 pkgs, 0 CVEs), Zero-Trust Terraform/K8s |
| **MAP** | **5 / 5** | Bản đồ 10/10 OWASP LLM Top 10, MITRE ATLAS Honeypot, MCP Tool Schema Pinning, 500+ Genetic Evasion Matrix |
| **MEASURE** | **5 / 5** | Red-Team **80/80** (0% FPR), Live Pentest **147/147**, Synthetic SLA Regression Gate |
| **MANAGE** | **5 / 5** | 12 CEP Rules tự mở SEV-1, 8 NIST SP 800-61r3 Playbooks, MCP Rug-Pull Quarantine, Envelope KMS Key Rotation |
---

## Cryptographic Attestation & Offline Ed25519 Verification

- **Certificate ID:** `ED25519-CERT-D21D2D52`
- **Signing Algorithm:** `Ed25519` (Asymmetric PKI — zero external dependencies)
- **Signer Key ID / Fingerprint:** `ed25519-fd9251e4` / `d002ee630a479cd7200f750828ed1814`
- **Issued At:** `2026-12-12T07:29:54.458Z`
- **Payload SHA-256 Digest:** `f9e9618b3538a636b5951c18e96754aafe21c9adac777e252a387cf823e723d6`
- **Ed25519 Signature (Base64):** `TdxbFS/LZw39Tz4P++3o8lsOyT6BRMFDfQHsb3uppha4wFddHx7+bekhdz0JUWaO19/sFCW7etVTIOyOwFyIAw==`
- **PII Safety Invariant:** Scanned via `redactPiiForLlm()` + verified **0% raw PII** before cryptographic signing.

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAxIghGE4RFjRp+wfN6RQPG33fUrt63ZVwdUxrEUuY2Rs=
-----END PUBLIC KEY-----
```
