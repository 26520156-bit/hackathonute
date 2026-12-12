# SECURITY DEPLOYMENT & OPERATIONS CHECKLIST (PRODUCTION HARDENING)

> **Dự án:** Hackathon 2026 — AI Defense (`:4001`), Anti-Scam (`:4002`), Web Dashboard Gateway (`:3000`)  
> **Tiêu chuẩn áp dụng:** OWASP Top 10 Web + OWASP Top 10 for LLM (2025/2026) + Nghị định 13/2023/NĐ-CP + NHNN TT50/2024 & QĐ 2345

---

## 1. Bí mật & Biến Môi trường (Secrets Management)
- [ ] Tuyệt đối không commit `.env` (đã khóa tại `.gitignore`: `.env`, `.env.*`, `!.env.example`).
- [ ] Sinh khóa mạnh tối thiểu 256-bit bằng CSPRNG trước khi chạy Production:
  ```powershell
  node -e "console.log('ADMIN_API_TOKEN=' + require('crypto').randomBytes(32).toString('hex'))"
  node -e "console.log('HUB_SECRET_TOKEN=' + require('crypto').randomBytes(32).toString('hex'))"
  node -e "console.log('PII_VAULT_KEY_HEX=' + require('crypto').randomBytes(32).toString('hex'))"
  node -e "console.log('AI_DEFENSE_HANDOFF_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
  ```
- [ ] Bật `NODE_ENV=production` và `REQUIRE_ADMIN_AUTH=1` trên cả `:4001`, `:4002`, `:3000`.
- [ ] Thiết lập `CORS_ALLOWED_ORIGINS=https://app.yourdomain.vn` (tuyệt đối không dùng `*`).

---

## 2. Cloudflare Reverse Proxy, Edge WAF & Origin Lock (Tiêu chuẩn #19)
- [ ] **SSL/TLS Mode:** Bật **Full (Strict)** kèm Origin Certificate (chứng chỉ Cloudflare Origin 15 năm hoặc Let's Encrypt).
- [ ] **Always Use HTTPS & HSTS:** Bật `Always Use HTTPS`, `Automatic HTTPS Rewrites`, và HSTS (`max-age=63072000; includeSubDomains; preload`) — đồng bộ với middleware `getHttpsRedirectUrl()` (301 redirect) trong `@hackathon/security-core`.
- [ ] **Tin cậy `CF-Connecting-IP` có kiểm soát:**
  - Chỉ đặt `TRUST_CF_HEADERS=1` **KHI VÀ CHỈ KHI** firewall máy chủ (UFW / AWS Security Group) đã khóa cổng 80/443 chỉ cho phép dải IP chính thức của Cloudflare (Origin Lock), chặn truy cập trực tiếp vào IP gốc để tránh giả mạo header `CF-Connecting-IP`.
  - Khi chạy local / không qua Cloudflare: giữ `TRUST_CF_HEADERS=0` (mặc định).
- [ ] **Cloudflare Edge WAF & Rate Limiting Rules:**
  - Bật **OWASP Core Ruleset** & **Cloudflare Managed Ruleset**.
  - Tạo Rate Limit Edge Rule bổ trợ cho Sliding-Window tầng app: `60 req/min/IP` trên `/api/v1/defense/*`, `30 req/min/IP` trên `/api/v1/scam/analyze-receipt*`.
  - Bật **Cloudflare Turnstile** chống bot trên form công khai và gửi token qua header `X-Turnstile-Token`.
  - Chặn đường dẫn rà quét tại Edge: `/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`, `/actuator` (đã có lớp chặn thứ hai `isScannerProbePath()` tại app trả 403).

---

## 3. Phân đoạn Mạng Container & Non-Root Runtime (Tiêu chuẩn #17 & #18)
- [ ] Chạy qua `security-qa/docker-compose.yml`:
  - `ai-defense` (`:4001`) và `anti-scam` (`:4002`) chỉ gắn `backend-isolated-net` (`internal: true`) và bind port về `127.0.0.1` — **không mở trực tiếp ra Internet**.
  - Chỉ Reverse Proxy (Nginx/Caddy/Cloudflare Tunnel) chuyển lưu lượng tới `web-dashboard` (`127.0.0.1:3000`).
  - Toàn bộ 3 Dockerfile (`security-qa/docker/Dockerfile.*`) chạy non-root `USER node`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, giới hạn CPU/RAM và `HEALTHCHECK`.

---

## 4. Database Least-Privilege User & Parameterized Queries (Tiêu chuẩn #12 & #18)
Hiện tại hệ thống sử dụng bộ nhớ RAM có băm mật mã bất biến (`AuditChain`, `SealedLog`, `AES-256-GCM PII Vault`) và tệp atomic JSON (không dùng chuỗi SQL ghép nối). Khi đấu nối PostgreSQL/Redis ở môi trường Production:
- [ ] **Luôn dùng Parameterized Queries** (`$1, $2` với `pg` hoặc Prisma/Drizzle), tuyệt đối không nội suy `${input}` vào SQL.
- [ ] **Tạo tài khoản DB quyền tối thiểu** (KHÔNG dùng `postgres` / `root`):
  ```sql
  -- Chạy 1 lần bởi DBA khi khởi tạo PostgreSQL Production
  CREATE ROLE aidefense_app LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  REVOKE ALL ON SCHEMA public FROM PUBLIC;
  GRANT USAGE ON SCHEMA public TO aidefense_app;
  GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aidefense_app;
  ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aidefense_app;
  -- Không cấp DROP, TRUNCATE, ALTER, CREATE cho ứng dụng runtime!
  ```

---

## 5. Structured Logging, Sentry, Backup & Healthchecks (Tiêu chuẩn #20)
- [ ] **Structured JSON Error Logging:** Mọi lỗi hệ thống đi qua `logStructuredSecurityEvent()` từ `@hackathon/security-core` — tự động che PII (Nghị định 13/2023) và lọc `pin/password/token/secret/stack`.
- [ ] **Log Rotation & SIEM:** Thu gom `stdout/stderr` JSON qua Vector/FluentBit đẩy sang Elastic/Splunk hoặc xuất định kỳ qua `GET /api/v1/defense/omega/siem-export?format=cef|ocsf|sigma`.
- [ ] **Sentry Error Tracking (tùy chọn Production):** Đặt `SENTRY_DSN` và cấu hình `beforeSend` lọc toàn bộ `request.headers.authorization`, `x-api-key`, `x-admin-token`, `cookie` và chạy `redactPiiForLlm()` trước khi gửi sự kiện.
- [ ] **Sao lưu định kỳ (Scheduled Backup):**
  - Chạy hàng ngày lúc 02:00 AM bằng Task Scheduler / Cron:
    ```powershell
    powershell.exe -ExecutionPolicy Bypass -File security-qa\ops\backup-security-state.ps1 -RetentionDays 14
    ```
  - Đồng bộ thư mục `.backups/security-state/` sang Object Storage mã hóa (S3 SSE-KMS / Cloudflare R2) kèm kiểm chứng `backup-manifest-sha256.json`.
- [ ] **Healthcheck Monitoring (Uptime Kuma / BetterStack / Prometheus):**
  - `GET http://127.0.0.1:4001/health` (M2 AI Defense)
  - `GET http://127.0.0.1:4002/health` (M3 Anti-Scam)
  - `GET http://127.0.0.1:3000/api/health-matrix` (M4 Gateway Mesh)
