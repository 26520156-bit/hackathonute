# AGENT_RULES.md — LUẬT BẮT BUỘC CHO 5 AI AGENT (HACKATHON 2026: 21H SPRINT)

> **BẮT BUỘC ĐỌC TRƯỚC MỌI TASK.** Mọi AI Agent (Antigravity / Claude / Cursor / Copilot) chạy trên 5 máy phải tuyệt đối tuân thủ 4 nguyên tắc dưới đây.

---

## 1. CÔ ĐỌNG TỐI ĐA — TOKEN SAVER MODE (BẮT BUỘC)
- **Đi thẳng vào code & lệnh thực thi:** Không chào hỏi rườm rà, không giải thích lý thuyết dài dòng, không tóm tắt lại yêu cầu của user.
- **Cấm in lại toàn bộ file lớn:** Chỉ dùng công cụ `edit_file` (surgical diff) trên đúng đoạn cần sửa.
- **Đọc file có chọn lọc:** Không đọc `node_modules`, `dist`, `.next`, `package-lock.json` hoặc các thư mục ngoài lãnh thổ máy mình (trừ `/contracts/` và `/shared/security-core/` ở chế độ **CHỈ ĐỌC**).
- **Báo cáo kết quả <= 5 gạch đầu dòng:** Chỉ nêu file đã sửa, kết quả test/typecheck và lệnh chạy.

---

## 2. PHÂN VÙNG LÃNH THỔ ĐỘC LẬP (ZERO MERGE CONFLICT)

| Máy | Phụ trách | Nhánh Git cố định | Thư mục ĐƯỢC PHÉP SỬA (Write) | Thư mục CHỈ ĐỌC (Read-Only) |
| :--- | :--- | :--- | :--- | :--- |
| **M1** | Tech Lead & Architect | `feat/m1-lead` | `/contracts/`, `/shared/security-core/`, root configs | Toàn bộ repo |
| **M2** | Nhân (AI Defense) | `feat/m2-ai-defense` | `/services/ai-defense/` | `/contracts/`, `/shared/security-core/` |
| **M3** | Quân (Anti-Scam) | `feat/m3-anti-scam` | `/services/anti-scam/` | `/contracts/`, `/shared/security-core/` |
| **M4** | Thiên (Web & Bot) | `feat/m4-frontend` | `/apps/web-dashboard/` | `/contracts/`, `/shared/security-core/` |
| **M5** | Kha (RedTeam & QA) | `feat/m5-redteam-qa` | `/security-qa/` | Toàn bộ repo (chỉ đọc để test) |

### Luật Thép về Ranh Giới:
1. **NGHIÊM CẤM M2, M3, M4, M5 tự ý sửa** `/contracts/types.ts`, `/contracts/api_schema.json`, `/shared/security-core/*`, hoặc `package.json` ở thư mục gốc.
2. Cần thêm field vào API JSON? Nhắn Tech Lead (M1) cập nhật `/contracts/`, push vào `develop`, sau đó các máy `git pull origin develop`.
3. Cần cài thư viện riêng cho service nào -> chạy `npm install <pkg>` **bên trong thư mục của service đó** (không sửa root `package.json` nếu không phải M1).

---

## 3. QUY TRÌNH ĐỒNG BỘ GITHUB CHUẨN

### Trước khi bắt đầu mỗi task:
```bash
git checkout feat/<nhanh-cua-may-minh>
git pull origin develop
```

### Quy ước Commit Message bắt buộc:
- Máy 1: `[M1] update contracts schema for receipt OCR`
- Máy 2: `[M2] add RAG fact-checker vector lookup`
- Máy 3: `[M3] integrate vision OCR & ELA tampering score`
- Máy 4: `[M4] build dual-mode Enterprise/Citizen UI & Telegram webhook`
- Máy 5: `[M5] add 30 OWASP & prompt-injection redteam payloads`

### Trước khi Push / Tạo PR về `develop`:
1. Kiểm tra `git status` — đảm bảo **100% file thay đổi nằm đúng trong thư mục lãnh thổ của máy mình**.
2. Tuyệt đối không commit `.env`, API Key thật, hoặc file ảnh/video test nặng > 5MB.
3. Chạy kiểm tra kiểu dữ liệu khớp `/contracts/types.ts`.

---

## 4. CHUẨN KIẾN TRÚC BẢO MẬT BẤT BIẾN (SECURITY INVARIANTS)
1. **PII Redaction First (Nghị định 13/2023/NĐ-CP):** Mọi văn bản trước khi gửi ra LLM bên ngoài (Gemini / OpenAI / Bedrock) hoặc ghi log đều **PHẢI** qua `redactPiiForLlm()` từ `@hackathon/security-core`.
2. **Risk Floor Principle:** Đầu ra của LLM không được tin cậy tuyệt đối — phải qua `enforceRiskFloor()` để LLM không bao giờ hạ mức rủi ro xuống thấp hơn Deterministic Rules Baseline (chống Prompt Injection hạ điểm rủi ro).
3. **Fail-Safe Fallback (< 50ms):** Khi API LLM/OCR bên ngoài lỗi hoặc quá thời gian chờ, dùng `CircuitBreaker` tự động chuyển về bộ luật cục bộ trong `@hackathon/security-core` để bản Demo trước Ban Giám Khảo không bao giờ treo.
