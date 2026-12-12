# Antigravity Workspace Rules — Hackathon 2026: AI DEFENSE & ANTI-SCAM

> Đồng bộ trực tiếp với `AGENT_RULES.md` tại thư mục gốc. Mọi AI Agent trong workspace này PHẢI tuân thủ nghiêm ngặt:

## 1. Token Saver & Surgical Execution
- Trả lời cực kỳ ngắn gọn, đi thẳng vào code/lệnh, không giải thích lý thuyết dài dòng.
- Dùng `edit_file` cho thay đổi nhỏ; KHÔNG viết lại hay in toàn bộ file dài ra khung chat.
- Không quét `node_modules`, `.git`, `dist`, `.next`.

## 2. Strict Territory Isolation (Zero Merge Conflict)
- Xác định nhánh Git hiện tại (`git branch --show-current`) trước khi sửa file:
  - `feat/m1-lead` -> Chỉ sửa `/contracts/`, `/shared/security-core/`, cấu hình gốc.
  - `feat/m2-ai-defense` -> Chỉ sửa `/services/ai-defense/`.
  - `feat/m3-anti-scam` -> Chỉ sửa `/services/anti-scam/`.
  - `feat/m4-frontend` -> Chỉ sửa `/apps/web-dashboard/`.
  - `feat/m5-redteam-qa` -> Chỉ sửa `/security-qa/`.
- Nếu đang ở nhánh M2/M3/M4/M5 mà cần thay đổi `/contracts/` hoặc `/shared/security-core/`, DỪNG LẠI và báo cho M1 (Tech Lead).

## 3. Git Sync & Commit Prefix
- Luôn `git pull origin develop` trước khi code tính năng mới.
- Mọi commit bắt buộc gắn tiền tố `[M1]`, `[M2]`, `[M3]`, `[M4]`, hoặc `[M5]`.
- Không bao giờ commit khóa bí mật (`.env`, API keys).

## 4. Security Architecture Defaults
- Luôn chuẩn hóa chuỗi đầu vào qua `normalizeForRules()` (chống zero-width & homoglyph evasion).
- Luôn che PII (`CCCD`, `PHONE`, `BANK_ACCOUNT`, `EMAIL`, `API_KEY`) qua `redactPiiForLlm()` trước khi gọi LLM.
- Luôn áp dụng `enforceRiskFloor()` khi kết hợp điểm rủi ro từ LLM với bộ luật cơ sở.
