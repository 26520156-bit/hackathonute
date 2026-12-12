# SECURITY 20-POINT PRE-DEPLOY AUDIT & HARDENING REPORT

> **Dự án:** Hackathon 2026 — AI Defense (`:4001`) · Anti-Scam (`:4002`) · Web Dashboard Gateway (`:3000`)  
> **Nhánh kiểm toán:** `feat/security-hardening-audit` (tách sạch từ `origin/develop` `95f6c83`)  
> **Ngày kiểm toán:** `2026-12-12`  
> **Trạng thái tổng thể:** **20/20 TIÊU CHUẨN ĐẠT CHUẨN — 7/7 LỖ HỔNG M5 ĐÃ VÁ TRIỆT ĐỂ — 100% TEST SUITE XANH**  
> **Ranh giới bảo toàn:** 0 chỉnh sửa trong `apps/web-dashboard/public/*` và `contracts/types.ts`.

---

## 1. Tổng hợp Kết quả Kiểm thử Toàn Monorepo (100% PASS)

| Bộ Kiểm thử | Lệnh thực thi | Kết quả | Điểm nhấn |
| :--- | :--- | :---: | :--- |
| **TypeScript Typecheck** | `npm.cmd run typecheck` | **0 Lỗi** | 100% khớp locked `contracts/types.ts` |
| **M2 AI Defense Self-Test** | `npm.cmd --workspace=@hackathon/ai-defense run test` | **48/48 PASS** | Prompt Firewall, Proxy, Tool Guard, MCP, DLP, Vault, Honeypot |
| **M3 Anti-Scam Self-Test** | `npx.cmd tsx services/anti-scam/src/self-test.ts` | **100% PASS** | Intel Hub, Guardian Escrow, Risk Fusion, Receipts, Merkle |
| **M4 Web Dashboard Self-Test** | `npm.cmd --workspace=@hackathon/web-dashboard run test` | **79/79 PASS** | Full Gateway, Bot Webhooks, Static Integrity, SSE |
| **M5 Live 3-Server Pentest** | `npm.cmd --workspace=@hackathon/security-qa run pentest:live` | **147/147 PASS (100%)** | Tăng từ `144/147` lên **147/147** (Avg `6.02ms`, P95 `14.57ms`) |
| **20-Point Hardening Verifier** | `npx.cmd tsx security-qa/scanners/hardening-20point-verify.ts` | **13/13 PASS (100%)** | JSON null, 520KB ReDoS, Magic Bytes, 413, IDOR, RBAC, CORS, CSP |
| **Monorepo SAST & ReDoS Hunter** | `npm.cmd --workspace=@hackathon/security-qa run sast:scan` | **0 Errors (PASS)** | **148 files / 747 RegExps:** `RealSecrets=0`, `ReDoS=0`, `ProdErrors=0` |

---

## 2. Xác nhận Vá Triệt để 7 Lỗ hổng Thật từ Báo cáo M5

| Mã lỗi M5 | Mức độ | Mô tả lỗ hổng ban đầu | Cách vá & Tệp đã sửa | Trạng thái |
| :--- | :---: | :--- | :--- | :---: |
| **ADV-M2-01** | CRITICAL | Gửi JSON `null` tới `:4001` gây crash tiến trình (`ECONNRESET`) | Chặn cứng non-object JSON bằng `parseJsonObjectBody()` (400) + bọc top-level `try/catch` tại `services/ai-defense/src/index.ts` | **FIXED & VERIFIED** |
| **ADV-M3-01** | MEDIUM | Gửi JSON `null` tới `:4002` trả HTTP 500 | Chuyển `parseJsonBody()` sang `parseJsonObjectBody()` trả 400 `INVALID_JSON_OBJECT` tại `services/anti-scam/src/index.ts` | **FIXED & VERIFIED** |
| **ADV-M4-01** | MEDIUM | Gửi JSON `null` tới `:3000` trả HTTP 500 | Chuyển `readJsonBody()` sang `readLimitedBody()` + `parseJsonObjectBody()` trả 400 tại `apps/web-dashboard/src/server.ts` | **FIXED & VERIFIED** |
| **ADV-M4-02** | HIGH | ReDoS bậc hai trên 520KB tại `bot-webhooks.ts:184` (>2.5s timeout) + 3 regex ReDoS SAST | Giới hạn text 16KB & tối ưu tuyến tính 4 regex (`bot-webhooks.ts`, `phase4-client.ts`, `vision-receipt-forensics.ts`, `bec-email-forensics.ts`) -> `ReDoS=0` / 747 regexes | **FIXED & VERIFIED** |
| **LP-137** | MEDIUM | Lệch proxy M4->M3 `/api/scam/graph/investigate` (`seedNode` vs `query` & kiểm tra `data.campaign`) | Chuẩn hóa mapping `query: payload.query ?? payload.seedNode ?? payload.campaignId` và chấp nhận live payload M3 trong `apps/web-dashboard/src/phase3-client.ts` | **FIXED (147/147)** |
| **LP-138** | MEDIUM | Lệch proxy M4->M3 `/api/scam/analyze-crypto-scam` (`textOrTx` vs `text`/`txDataHex`) | Ánh xạ `text` & trích xuất `txDataHex` (0x...) khi chuyển tiếp M3 trong `apps/web-dashboard/src/phase4-client.ts` | **FIXED (147/147)** |
| **LP-140** | MEDIUM | Lệch proxy M4->M3 `/api/scam/analyze-html-dom` (`html` vs `htmlSnapshot`) | Ánh xạ `htmlSnapshot: payload.htmlSnapshot ?? payload.html` khi gọi M3 trong `apps/web-dashboard/src/phase6-client.ts` | **FIXED (147/147)** |

---

## 3. Bảng Chấm điểm Chi tiết 20/20 Tiêu chuẩn Bảo mật

### Nhóm 1: Tài khoản & Phiên Đăng nhập (Auth & Session)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **1** | **Hash Password / PIN / API Token bằng `scrypt` + `timingSafeEqual`** | **FIXED / PASS** | Bổ sung `hashSecretWithScrypt()` & `verifySecretWithScrypt()` (`N=16384,r=8,p1`, 16-byte random salt, `crypto.timingSafeEqual`) tại `shared/security-core/src/service-auth.ts`; nâng cấp Guardian fallback PIN tại `apps/web-dashboard/src/phase4-client.ts` (bỏ SHA-256 không salt); xác minh `tenant-rbac-manager.ts` và `guardian-escrow.ts` dùng `scryptSync` + `timingSafeEqual` và 0 khóa thô trong RAM. |
| **2** | **Rate Limit Login & API Nhạy cảm (429 + `Retry-After`)** | **FIXED / PASS** | Sliding-Window Rate Limiting đồng bộ trên cả `:4001` (60/min), `:4002` (90/min, 30/min cho upload biên lai) và `:3000` (120/min). Đã bổ sung header `Retry-After` cho HTTP 429 trên `apps/web-dashboard/src/server.ts`. |
| **3** | **Session / Token phải có Hạn sử dụng (`exp` / `maxAge`)** | **FIXED / PASS** | `verifySessionToken()` từ chối token thiếu hoặc quá `exp`; Guardian Challenge hết hạn 10 phút (đã bổ sung `expiresAtMs` cho fallback M4); AES-256-GCM PII Vault hết hạn 5 phút trên cả M2 & M4 (`phase6-client.ts`); Handoff HMAC envelope hết hạn 2 phút. |

### Nhóm 2: Đừng Tự Lộ Đồ (Information Disclosure)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **4** | **Xóa Debug Log thừa in PII / PIN / Secret / Stack** | **FIXED / PASS** | Đã gỡ bỏ dòng log in plaintext `sharedPin` tại `services/anti-scam/src/intel-hub/guardian-escrow.ts:143`; loại bỏ hardcoded key string `HACKATHON_2026_M4_AES256_GCM_VAULT_KEY` tại `apps/web-dashboard/src/phase6-client.ts:349`; rà soát toàn bộ `console.*` trên `shared/`, `services/`, `apps/`. |
| **5** | **Không để Secret ở Frontend & Chặn `.env*`** | **PASS** | Quét toàn bộ `apps/web-dashboard/` & `services/anti-scam/chrome-extension/` kết hợp `sast:scan`: **0 Real Production Secrets** (`RealSecrets=0`). `.gitignore` khóa cứng `.env`, `.env.*` (chỉ chừa `!.env.example`). |
| **6** | **Không Show Lỗi Chi tiết / Stack Trace ra ngoài** | **FIXED / PASS** | Chuẩn hóa `buildSafeClientError()` trong `shared/security-core/src/http-hardening.ts` và gắn global `try/catch` trên cả `:4001`, `:4002`, `:3000`. Kiểm chứng không lộ stack trace hay đường dẫn ổ đĩa (`C:\`, `D:\`, `/app/`). |

### Nhóm 3: Dữ liệu User gửi lên (Input & Upload Validation)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **7** | **Giới hạn File Upload bằng MIME + Magic Bytes** | **FIXED / PASS** | Tạo `validateUploadMagicBytes()` trong `shared/security-core/src/http-hardening.ts` (chỉ cho phép JPEG `FF D8 FF`, PNG `89 50 4E 47`, WebP `RIFF..WEBP`, PDF `%PDF`; chặn cứng `.html`, `.svg`, `.exe`, `.sh`, `.js` kể cả khi đổi đuôi `.png`/`.jpg` -> HTTP `415`). Gắn vào `/analyze-receipt` & `/analyze-receipt-deep` trên cả `:4002` và `:3000`. |
| **8** | **Giới hạn Dung lượng Body (413) + Vá ReDoS** | **FIXED / PASS** | Áp cứng `readLimitedBody()`: `<= 1MB` cho JSON text APIs, `<= 6MB` cho upload ảnh base64 trên cả 3 server -> HTTP `413 PAYLOAD_TOO_LARGE`. Vá toàn bộ 4 lỗi ReDoS (`bot-webhooks.ts`, `phase4-client.ts`, `vision-receipt-forensics.ts`, `bec-email-forensics.ts`) -> `ReDoS=0/747`. |
| **9** | **Validate ở Server + Vá JSON `null` + Sửa Proxy Contract** | **FIXED / PASS** | Chuẩn hóa `parseJsonObjectBody()` (chặn `null`, array, primitive -> 400 + lọc `__proto__`/`constructor`/`prototype`) trên cả 3 server. Vá 3 lệch proxy M4->M3 (`LP-137`, `LP-138`, `LP-140`) đạt **147/147** `pentest:live`. |

### Nhóm 4: Tự Thử Phá Web của Mình (Access Control & Injection)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **10** | **Chống IDOR (UUIDv4 + Ownership Check)** | **FIXED / PASS** | PII Vault (`tokenize-pii` / `detokenize-pii`), Guardian Escrow (`GRD-<UUIDv4>`), Multi-Tenant RBAC (`x-api-key` + `x-tenant-id`) đều dùng định danh ngẫu nhiên mật mã & xác minh chủ sở hữu -> chặn truy cập chéo bằng HTTP `403`. |
| **11** | **Chống Leo thang Đặc quyền (RBAC Admin Middleware)** | **FIXED / PASS** | Bổ sung `verifyAdminAuthorization()` trong `shared/security-core/src/service-auth.ts` và gắn lên `PUT /api/v1/defense/policies`, `POST /api/v1/defense/omega/tenants/issue-key`, `GET /api/v1/defense/attacker-profiles` (`:4001`) cùng `PUT /api/defense/policies`, `GET /api/defense/attacker-profiles` (`:3000`). Từ chối `x-role: user` và Bearer `citizen` bằng `403 Forbidden`; hỗ trợ `REQUIRE_ADMIN_AUTH=1` ở Production. |
| **12** | **Database Queries Parameterized** | **PASS / INFRA-NOTE** | Đã rà soát 100% codebase (`sast:scan` `M5-SINK-004 = 0`): không có truy vấn SQL/NoSQL ghép chuỗi từ input người dùng (hiện dùng in-memory hash chain & atomic JSON). Đã cung cấp chuẩn Parameterized Query & tài khoản DB tối thiểu trong `SECURITY_DEPLOY_CHECKLIST.md`. |

### Nhóm 5: Khóa phía Trình duyệt (Browser Security)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **13** | **Bắt buộc HTTPS (Production 301 + HSTS)** | **FIXED / PASS** | Bổ sung `getHttpsRedirectUrl()` trong `shared/security-core/src/edge-rate-limit.ts` và tích hợp trên cả `:4001`, `:4002`, `:3000` (redirect `301` khi `NODE_ENV=production` & `x-forwarded-proto: http`) cùng HSTS `max-age=63072000; includeSubDomains; preload`. |
| **14** | **Đầy đủ Security Headers (CSP, Permissions-Policy, ...)** | **FIXED / PASS** | Nâng cấp `OWASP_SECURITY_HEADERS` trong `shared/security-core/src/edge-rate-limit.ts` bổ sung đầy đủ `Permissions-Policy: camera=(), geolocation=(), payment=(), usb=()`, `Content-Security-Policy` (tương thích Canvas/SVG/SSE/Dashboard), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security`. |
| **15** | **Cookie `HttpOnly + Secure + SameSite`** | **FIXED / PASS** | Tạo & kiểm thử `buildSecureSessionCookie()` trong `shared/security-core/src/service-auth.ts` bắt buộc đủ `HttpOnly`, `SameSite=Lax|Strict`, `Max-Age`, và tự động bật `Secure` trên HTTPS / `NODE_ENV=production`. |

### Nhóm 6: Đừng Mở Toang Server (Infrastructure & Network)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **16** | **CORS Nghiêm ngặt (Không dùng Wildcard `*`)** | **FIXED / PASS** | Gỡ bỏ hoàn toàn nhánh `allowedOrigins.includes("*")` trong `shared/security-core/src/edge-rate-limit.ts`; chỉ whitelist `localhost:3000`, `127.0.0.1:3000`, `CORS_ALLOWED_ORIGINS` (lọc bỏ `*`) và `chrome-extension://<32-char-id>`. Origin lạ (`https://evil.com`) bị từ chối `403` ở `OPTIONS` và không nhận `Access-Control-Allow-Origin`. |
| **17** | **Internal Services & DB Không Mở Public** | **FIXED / INFRA-NOTE** | Cập nhật `security-qa/docker-compose.yml`: bind toàn bộ cổng về `127.0.0.1` (`4001`, `4002`, `3000`), bật `REQUIRE_ADMIN_AUTH=1`, phân đoạn mạng `edge-dmz-net` và `backend-isolated-net` (`internal: true`). |
| **18** | **Least-Privilege DB User & Non-Root Containers** | **PASS / INFRA-NOTE** | Xác minh cả 3 Dockerfile (`Dockerfile.ai-defense`, `Dockerfile.anti-scam`, `Dockerfile.web-dashboard`) đều chạy non-root `USER node`, `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`. Đã bổ sung SQL tạo PostgreSQL user quyền tối thiểu trong `SECURITY_DEPLOY_CHECKLIST.md`. |

### Nhóm 7: Lớp Cuối trước khi Public (Edge & Operations)

| # | Tiêu chuẩn | Trạng thái | Bằng chứng triển khai & Tệp liên quan |
| :-: | :--- | :---: | :--- |
| **19** | **Cloudflare Reverse Proxy / WAF & `CF-Connecting-IP`** | **PASS / INFRA-NOTE** | Xác minh `getRealClientIp()` chỉ tin cậy `CF-Connecting-IP` khi `TRUST_CF_HEADERS=1` (chặn giả mạo IP khi chạy trực tiếp). Đã hoàn thiện hướng dẫn triển khai Cloudflare Full Strict SSL, Edge WAF, Turnstile và Origin Lock tại `SECURITY_DEPLOY_CHECKLIST.md`. |
| **20** | **Backup + Structured Error Logging + Healthcheck** | **FIXED / PASS** | Tạo `logStructuredSecurityEvent()` (tự che PII & loại bỏ secret/stack) trong `shared/security-core/src/http-hardening.ts`; tạo & chạy thử thành công script sao lưu kèm SHA-256 manifest `security-qa/ops/backup-security-state.ps1`; xác minh `/health` trên cả 3 server & hướng dẫn Sentry/Log Rotation trong `SECURITY_DEPLOY_CHECKLIST.md`. |
