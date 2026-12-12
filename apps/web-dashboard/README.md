# Máy 4 (Thiên) — `/apps/web-dashboard/`
- **Nhánh Git:** `feat/m4-frontend`
- **Port:** `3000`
- **Nhiệm vụ chính:**
  1. Giao diện Web Demo trực quan 2 chế độ chuyển đổi mượt mà:
     - **Chế độ Doanh nghiệp (`ENTERPRISE_SOC`):** Theo dõi LLM Firewall, Prompt Injection, PII Masking, Tamper-Evident Audit Chain.
     - **Chế độ Người dân (`CITIZEN_SHIELD`):** Tra cứu nhanh tin nhắn lừa đảo, kiểm tra link giả mạo ngân hàng/VNeID, tải ảnh biên lai kiểm tra chỉnh sửa.
  2. Webhook tích hợp **Bot Telegram** (`/api/webhooks/telegram`) & **Bot Zalo OA** (`/api/webhooks/zalo`) gọi sang M2 (`:4001`) và M3 (`:4002`).
