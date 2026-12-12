# CẨM NANG HỎI ĐÁP BAN GIÁM KHẢO — TRUSTSHIELD.AI (12 CÂU HỎI KHÓ NHẤT)

> Mọi con số, kiến trúc và điều khoản pháp lý dưới đây đều đối chiếu trực tiếp từ mã nguồn và báo cáo kiểm định thực tế trong Monorepo Hackathon 2026.

---

### Câu 1: Tại sao gộp 11 microservices vào 1 cổng (`api/index.ts`) — khi lên production có bị nghẽn cổ chai hoặc cold-start nặng trên Serverless không?
- **Trả lời sắc bén:** Kiến trúc của chúng em tách rõ *phát triển độc lập 11 workspace* và *triển khai linh hoạt 2 chế độ*:
  1. **Chế độ Hợp thể Serverless (`api/index.ts`):** Dùng **Zero-Socket In-Process Bridge (`dispatchInProcess`)** định tuyến trực tiếp qua `EventEmitter` / `PassThrough` ngay trong cùng tiến trình Node.js — không tốn overhead mở TCP socket nội bộ, tổng **0 external runtime npm dependencies** nên cold-start siêu nhẹ và chạy trọn 11 sản phẩm trên 1 tên miền Vercel duy nhất.
  2. **Chế độ Microservices phân tán (Kubernetes / Docker):** Mỗi dịch vụ (`:3000`, `:4001`..`:4010`) đều có HTTP server, `GET /health`, `GET /metrics` (Prometheus) và `GET /openapi.json` độc lập để tách pod tự động scale ngang theo tải thực tế của từng trụ cột (ví dụ tách riêng `:4001` cho LLM traffic lớn hoặc `:4008` cho giờ cao điểm quán ăn).
- **Dẫn chứng thực tế:** `api/index.ts`, `security-qa/PRE_DEMO_SECURITY_GATE.md` (**Fullstack Soak 2,000/2,000 OK, 736.36 TPS, 0% 5xx**; **CIS Docker Benchmark v1.6 đạt 31/34 = 91.18%**).

---

### Câu 2: Kẻ lừa đảo cố tình viết lách kiểu Teencode (`c.0.n.g a.n`, chèn emoji, không dấu) hoặc dùng Prompt Injection biến thể mới — làm sao đạt chặn cao mà không báo oan (False Positive) cho tin nhắn đời thường?
- **Trả lời sắc bén:** Hệ thống không dùng Regex đơn lẻ mà kết hợp **đường ống khử nhiễu đa tầng + phân loại học máy thuần TypeScript + tầng miễn nhiễm câu đời thường**:
  - **Với AI Defense (`:4001`):** Bộ phân loại Prompt Injection ML huấn luyện trên **240 mẫu** + **Streaming SSE Canary Kill-Switch** + kiểm soát sàn rủi ro (`enforceRiskFloor`). Kết quả Red-Team thực tế: **80/80 chặn 100% tấn công, 0.00% False Positive**, độ trễ trung bình **0.28ms** (P95 **1.16ms**).
  - **Với Anti-Scam tiếng Việt (`:4002`):** Bộ giải mã **10 tầng khử nhiễu** (`vn-nlp-deobfuscator.ts`: gỡ dấu chấm chen từ, emoji, Leetspeak `0→o / 4→a / 3→e`, khóa ngữ âm tiếng Việt) kết hợp phân loại **N-gram TF-IDF + Naive Bayes/Cosine** huấn luyện trên kho **200 mẫu** (140 mẫu lừa đảo 10 thể loại + 60 mẫu giao dịch thật như *"Mẹ đi công an làm lại CCCD"*, *"Chuyển 2 triệu học phí cho cô giáo"*).
- **Dẫn chứng thực tế:** `security-qa/reports/EXECUTIVE_AUDIT_SUMMARY.md` (**80/80 Core Red-Team, 0.00% FPR**); `services/anti-scam/omega-lab/OMEGA_BENCHMARK_REPORT.md` (**155/155 PASS, 0.00% FPR, 3,107.7 TPS**); `services/anti-scam/forensics-v2/FORENSICS_V2_BENCHMARK.md` (**57 thương hiệu & cổng `.gov.vn` đạt 0.00% FPR**).

---

### Câu 3: Nếu kẻ gian gửi ảnh biên lai chuyển khoản giả qua Zalo hoặc Facebook Messenger làm xóa sạch toàn bộ metadata EXIF thì hệ thống có bị mù không?
- **Trả lời sắc bén:** **Không!** Chúng em thiết kế riêng bài toán "bill đã mất sạch EXIF" bằng **4 tầng giám định độc lập chạy thuần TypeScript**:
  1. **JPEG Quantization Table (DQT) 8×8 Fingerprinting:** Ngay cả khi Zalo xóa EXIF, bảng lượng tử hóa nén JPEG trong luồng byte vẫn giữ chữ ký khác biệt giữa ảnh chụp màn hình gốc iOS/Android và ảnh xuất lại từ Canva/Photoshop/Web tạo bill giả.
  2. **Copy-Move Forgery Block Detector (khối 8×8 pixel):** Bắt tận tay thủ đoạn copy số `"0"` dán lặp biến `100.000đ` thành `100.000.000đ`.
  3. **Error Level Analysis (ELA) & PNG Chunk/LSB Trailing Payload:** Soi sai lệch mức nén cục bộ vùng chữ số tiền và mã giao dịch.
  4. **Bộ quy chuẩn khuôn mẫu 12 Ngân hàng & Ví VN:** Đối chiếu regex mã giao dịch thật (`FT\d{12}`...), đơn vị tiền tệ (`VND`/`VNĐ`), dấu phân cách hàng nghìn và tỷ lệ khung hình điện thoại.
- **Dẫn chứng thực tế:** `services/anti-scam/omega-lab/binary-forensics-engine.ts`, `services/anti-scam/src/heavy-lab/vn-bank-receipt-templates.ts`, `services/anti-scam/src/engines/vision-receipt-forensics.ts`.

---

### Câu 4: Phân tích giọng nói Deepfake `.WAV` bằng FFT thuần TypeScript có đủ đáng tin cậy ngoài đời thực không? Tại sao không dùng mạng neural nặng?
- **Trả lời sắc bén:** Chúng em định vị đúng vai trò của bộ DSP/FFT (`:4002`) là **tầng sàng lọc tức thời tại biên (< 5ms, không cần GPU, không gửi giọng nói người dân lên server nước ngoài)** trước khi kích hoạt quy trình xác minh con người:
  - Giải mã nhị phân RIFF/WAVE PCM thật (chặn file đổi đuôi `.html → .wav` trả HTTP 400/415 ngay ở Magic Bytes), chạy **Radix-2 Cooley–Tukey FFT** đo 3 dấu hiệu âm học khách quan: khoảng lặng số tuyệt đối (Zero-Noise Silence Floor RMS ≈ 0), cắt phổ tần số cao của Vocoder (> 7.5 kHz) và biến thiên ZCR/Pitch Jitter bất thường.
  - Kết hợp đồng thời với **Lá chắn Video Call Deepfake (`deepfake-call-shield.ts`)** tự động sinh **"3 Thử Thách Xác Minh Người Thật"** (yêu cầu người gọi vẫy tay ngang mũi, nghiêng mặt, hỏi câu hỏi bí mật gia đình) để người lớn tuổi phá bẫy 100% mà không phụ thuộc duy nhất vào điểm xác suất AI.
- **Dẫn chứng thực tế:** `services/anti-scam/production-lab/audio-deepfake-dsp.ts`, `services/anti-scam/production-lab/PRODUCTION_SCAM_REPORT.md` (**207/207 PASS, 0% FPR trên mẫu sóng người mô phỏng**).

---

### Câu 5: Cơ sở pháp lý Việt Nam thay đổi liên tục năm 2025–2026 — làm sao đảm bảo hệ thống không tự mắc lỗi dẫn luật cũ (như Nghị định 13/2023) hoặc bịa mức phạt?
- **Trả lời sắc bén:** Đây chính là điểm khác biệt rất lớn của TrustShield.ai. Chúng em đối chiếu trực tiếp kho kiểm định pháp luật Việt Nam **`mhfed/vn-law-check` (cập nhật Công báo 21/11/2026)** và áp dụng 3 nguyên tắc chống ảo giác pháp lý nghiêm ngặt:
  1. **Sổ chuyển tiếp văn bản 2024–2026:** Cập nhật đầy đủ 14 nhóm văn bản đã hết hiệu lực: **Nghị định 13/2023/NĐ-CP** (hết hiệu lực 01/01/2026 → **Luật 91/2025/QH15 + NĐ 356/2025 + NĐ 330/2026**), **Luật ANM 2018** (→ **Luật 116/2025 + NĐ 333/2026**), **TT 35/2016** (→ **TT 50/2024/TT-NHNN**), **Luật CCCD 2014** (→ **Luật Căn cước 26/2023**), **Luật GDĐT 2005** (→ **Luật 20/2023**), bổ sung **Luật Trí tuệ nhân tạo 134/2025/QH15** và **Luật TMĐT 122/2025/QH15**.
  2. **Tuyệt đối không bịa mức phạt:** Phân biệt rõ mức phạt **Tổ chức** vs **Cá nhân/Hộ kinh doanh (bằng 1/2)** theo NĐ 330/2026; các luật chưa có nghị định xử phạt riêng (như Luật AI 134/2025) đều ghi rõ `CHƯA XÁC MINH` thay vì dùng nhầm số dự thảo "2 tỷ đồng".
  3. **Minh bạch vai trò hỗ trợ:** Mọi báo cáo và đơn tố giác đều có khuyến cáo miễn trừ trách nhiệm rõ ràng rằng đây là công cụ hỗ trợ rà soát kỹ thuật – pháp lý ban đầu, không thay thế luật sư hay cơ quan nhà nước.
- **Dẫn chứng thực tế:** `services/vn-legal-compliance-engine/VN_LAW_MONOREPO_AUDIT.md`, `services/vn-legal-compliance-engine/src/vn-statute-kb.ts` (**144 điều khoản + 14 bộ bắt luật cũ**), `LEGAL_ENGINE_BENCHMARK.md` (**278/278 PASS, 3,651.7 TPS, 0% FPR**).

---

### Câu 6: Sản phẩm chống lừa đảo xử lý rất nhiều số CCCD, SĐT, STK ngân hàng — hệ thống bảo vệ quyền riêng tư theo Luật 91/2025/QH15 (thay thế NĐ 13/2023) bằng cơ chế kỹ thuật nào?
- **Trả lời sắc bén:** Chúng em thực thi **Privacy-by-Design, Khiên PII ALLOW/DENY & Zero-Storage** xuyên suốt 5 tầng:
  1. **Khiên PII ALLOW/DENY trên Trình duyệt & Màn hình (`/` & `:4012`):** Chặn tức thì thao tác dán CCCD/SĐT/API Key ngay tại ô nhập liệu và yêu cầu đồng ý rõ ràng **ALLOW / DENY** trước khi quay màn hình live hay quét khuôn mặt Mobile.
  2. **Trước khi ra LLM ngoài (`:4001` & `:4002`):** Bắt buộc qua `redactPiiForLlm` + **PII Vault AES-256-GCM** (dùng token mã hóa thay thế, không bao giờ gửi CCCD/SĐT/API Key thô ra nhà cung cấp LLM quốc tế).
  3. **Kiểm định toán học CCCD 63 tỉnh (`:4002`):** Xác thực hoàn toàn trong bộ nhớ tạm `< 1ms`, **tuyệt đối không ghi số CCCD thô xuống log, RAM cache hay ổ đĩa**; mọi kết quả trả ra chỉ chứa bản che (`079******123`).
  4. **Sàn Tình báo TAXII 2.1 (`:4007`):** Cài sẵn **STIX PII Scrubber** tự động chặn mọi gói tình báo chứa CCCD, SĐT, STK thô hoặc tên công dân chưa ẩn danh trước khi phát tán liên ngân hàng (HTTP 422/400), gắn nhãn lưu trữ nội địa `VN_LOCALIZATION_ND53` và đồng hồ SLA xử lý khiếu nại **72 giờ**.
  5. **Biểu mẫu sự cố 72h & DPIA (`:4010`):** Xuất sẵn Mẫu 08 (thông báo vi phạm 72h theo Điều 23 Luật 91/2025) & Mẫu 09 (chuyển dữ liệu xuyên biên giới theo Điều 20 Luật 91/2025) đã che sạch 100% PII thô.
- **Dẫn chứng thực tế:** `shared/security-core/src/pii-masking.ts`, `services/anti-scam/forensics-v2/cccd-math-validator.ts`, `services/threat-intel-exchange/src/legal-retention-policy.ts`.

---

### Câu 7: MCP Security Gateway (`:4006`) khác gì với API Gateway thông thường (Kong/Nginx)?
- **Trả lời sắc bén:** API Gateway truyền thống chỉ kiểm tra HTTP header, JWT và rate limit — **hoàn toàn mù trước ngữ nghĩa JSON-RPC của giao thức Model Context Protocol (MCP)**:
  - **Chống Tool Poisoning:** Kẻ tấn công giấu lệnh prompt injection ngay bên trong chuỗi `description` của một MCP tool tưởng chừng vô hại; Gateway `:4006` quét sâu toàn bộ schema và mô tả tool trước khi chuyển cho AI Agent.
  - **Chống Rug-Pull bằng SHA-256 Pinning:** Khi lần đầu cài đặt tool, hệ thống ghim mã băm SHA-256 định nghĩa tool. Nếu server MCP bên thứ ba âm thầm sửa hành vi tool ở lần gọi sau (Rug-Pull), Gateway phát hiện sai hash và chặn ngay lập tức.
  - **Kiểm soát OWASP LLM06 (Excessive Agency) + HITL:** Hỗ trợ cả **Streamable HTTP** lẫn **STDIO Pipe**; tự động đẩy các lệnh phá hủy/trích xuất dữ liệu nhạy cảm vào hàng đợi phê duyệt con người (Human-in-the-Loop).
- **Dẫn chứng thực tế:** `services/mcp-security-gateway/MCP_GATEWAY_BENCHMARK.md` (**181/181 PASS, 533.4 TPS, 786 bản ghi audit SHA-256**).

---

### Câu 8: Trên Sàn Tình Báo Liên Ngân Hàng TAXII 2.1 (`:4007`), nếu 1 thành viên bị hack hoặc đối thủ cố tình báo xấu tên miền thật (`vietcombank.com.vn`) để làm tê liệt hệ thống thì sao?
- **Trả lời sắc bén:** Chúng em chống đầu độc dữ liệu (Data Poisoning) bằng **4 lớp bảo vệ toán học**:
  1. **Official Whitelist Immunity (Miễn nhiễm cứng):** Khóa cứng danh sách tên miền chính thức của Ngân hàng & Cơ quan Nhà nước VN (`vietcombank.com.vn`, `vneid.gov.vn`, `bocongan.gov.vn`, `gdt.gov.vn`, `momo.vn`...) — mọi nỗ lực đưa vào danh sách chặn đều bị từ chối cứng ngay cửa vào.
  2. **Byzantine-Resistant Weighted Quorum:** Một nguồn duy nhất (kể cả bị chiếm quyền) chỉ đưa chỉ báo vào trạng thái `UNVERIFIED` hoặc `SUSPICIOUS`; chỉ khi đạt đủ trọng số đồng thuận độc lập từ nhiều tổ chức (Ngân hàng Tier-1 = 0.45, Cơ quan/SOC = 0.50, Nhà mạng = 0.30, Cộng đồng = 0.15) mới tự động kích hoạt `CONFIRMED_MALICIOUS` và bắn Webhook ký HMAC-SHA256.
  3. **Exponential Time-Decay (chu kỳ bán rã 30 ngày):** Chỉ báo cũ không còn tái xác nhận sẽ tự giảm điểm rủi ro, tránh chặn oan tài nguyên đã thu hồi.
  4. **Cơ chế Khiếu nại minh bạch (`POST /api/exchange/disputes`):** Gỡ chặn có kiểm duyệt kèm chuỗi nhật ký SHA-256 và SLA 72 giờ.
- **Dẫn chứng thực tế:** `services/threat-intel-exchange/src/quorum-engine.ts`, `EXCHANGE_BENCHMARK.md` (**312/312 PASS, 2,552 TPS**, chặn XSS/SQLi/dãy số thô theo Luật 91/2025/QH15).

---

### Câu 9: Chủ quán ăn, tiệm cà phê hiện đã có SMS Banking hoặc Loa TingTing — tại sao họ lại cần VietShield POS Shield (`:4008`)?
- **Trả lời sắc bén:** Loa báo tiền thông thường chỉ giải quyết được 1 việc là *đọc số tiền sau khi tiền đã vào*, còn **bỏ ngỏ 4 lỗ hổng lớn nhất tại quầy SME**:
  1. **Chống dán đè mica VietQR:** Kẻ gian lén dán đè QR cá nhân lên bảng nhựa tại quầy, khách quét xong mất tiền mà loa của quán chẳng kêu. VietShield POS tạo **QR động gắn đúng mã đơn + số tiền** và khóa cấu hình gốc bằng **Owner PIN (`scryptSync`)** để nhân viên quét kiểm chứng bảng mica mỗi sáng.
  2. **Bắt ngay 5 chiêu lừa giờ cao điểm:** Bắt thiếu 1 số 0 (chuyển 50k cho đơn 500k), bắt ảnh bill giả chưa có IPN thật, bắt dùng lại ảnh bill đơn cũ (Replay), và cảnh báo đơn hủy/hoàn tiền bất thường.
  3. **Hỗ trợ chuẩn Webhook IPN HMAC-SHA256 (SePay / Casso)** chạy thẳng trên trình duyệt điện thoại cũ hoặc máy tính bảng sẵn có của quán — **không tốn tiền mua phần cứng loa độc quyền**.
  4. **1 dòng nhúng Widget Shadow DOM:** Chủ shop bán hàng online nhúng thẳng vào web chốt đơn trong 30 giây.
- **Dẫn chứng thực tế:** `apps/merchant-pos-shield/POS_SHIELD_BENCHMARK.md` (**257/257 PASS, 15 ngân hàng EMVCo VietQR, 1,721 TPS**).

---

### Câu 10: Vì sao nhóm chọn tự xây dựng 100% bằng TypeScript thuần với **0 external runtime npm dependencies** thay vì dùng LangChain, OpenCV hay các thư viện có sẵn?
- **Trả lời sắc bén:** Đây là quyết định kỹ thuật có chủ đích vì 3 lý do thực tế trong an ninh mạng:
  1. **Triệt tiêu rủi ro chuỗi cung ứng (Supply-Chain Zero-CVE):** Một ứng dụng Node.js thông thường kéo theo 500–1,200 gói npm trung gian đầy lỗ hổng. Nhờ tự viết thuần Node 20+ built-ins (`node:crypto`, `node:http`, `node:dns`, `node:tls`), bản kiểm kê **CycloneDX 1.5 SBOM** của toàn bộ Monorepo chỉ có **38 thành phần** (6 nội bộ + 32 dev/build, **0 dependency runtime ngoài**) và đạt **0 CVEs**.
  2. **Hiệu năng & Chi phí hạ tầng tối ưu:** Độ trễ xử lý nội bộ **0.28–5ms**, thông lượng **1,216 – 3,651 TPS** trên 1 máy laptop thường không cần GPU, giúp hạ giá thành gói SME xuống **99.000đ/tháng** mà vẫn có biên lợi nhuận cao.
  3. **Kiểm soát 100% tính tất định (Deterministic Security):** Khi LLM ngoài (Gemini/OpenAI) bị nghẽn mạng hoặc lỗi, toàn bộ lớp phòng thủ lõi, CircuitBreaker và `enforceRiskFloor` vẫn hoạt động 100% không bao giờ hạ ngưỡng an toàn.
- **Dẫn chứng thực tế:** `security-qa/PRE_DEMO_SECURITY_GATE.md` (**CycloneDX 1.5 SBOM: 0 CVEs**), `SECURITY_20POINT_AUDIT_REPORT.md` (**20/20 PASS, SAST 148 files / 747 RegExps → 0 RealSecrets, 0 ReDoS**).

---

### Câu 11: Mô hình kinh doanh (Business Model) và chiến lược tiếp cận 5 triệu hộ kinh doanh SME cùng các doanh nghiệp Việt Nam ra sao?
- **Trả lời sắc bén:** Chúng em đi theo mô hình **B2B2C "Lá chắn miễn phí kéo phễu — Doanh nghiệp & SME trả phí"**:
  - **Tầng 1 — Freemium Công dân (0đ):** Miễn phí Web Dashboard, Mobile PWA, Học viện Người Cao Tuổi (`/academy/`) và Bot Telegram/Zalo để lan tỏa cộng đồng, tạo nguồn dữ liệu mẫu xu hướng lừa đảo mới (đã ẩn danh PII) và xây dựng uy tín thương hiệu.
  - **Tầng 2 — Gói SME VietShield POS (99.000đ/tháng/quầy):** Chỉ cần chặn **1 bill giả 200.000đ là chủ quán đã lời gấp đôi cả tháng**. Kênh phân phối trực tiếp qua đối tác cổng thanh toán (SePay, Casso), hội nhóm chủ quán F&B và cộng tác viên địa phương.
  - **Tầng 3 — Enterprise AI Defense, MCP, Legal & SOC (từ 15–80 triệu đ/tháng hoặc On-Premise License):** Bán cho Ngân hàng, Fintech, Công ty phần mềm và Tập đoàn đang triển khai AI nội bộ cần chặn rò rỉ dữ liệu, tuân thủ Luật 91/2025 & Luật AI 134/2025, và kết nối SDK nhúng (`/sdk/demo-bank`) hoặc feed TAXII 2.1 (`:4007`).

---

### Câu 12: Nếu 1 microservice phía sau bị sập đột ngột giữa lúc khách hàng đang sử dụng hoặc bị tấn công làm ngập (Fuzzing / DoS) thì hệ thống xử lý thế nào?
- **Trả lời sắc bén:** Toàn bộ hệ thống đã vượt qua bài kiểm thử hỗn loạn (Chaos Engineering) khắc nghiệt của đội M5 Security QA:
  1. **Failover 0ms Downtime:** Dashboard và Gateway bọc sẵn `CircuitBreaker` + cơ chế dự phòng an toàn (fail-safe/fallback). Trong bài test **Chaos Backend-Kill** (cố tình tắt nóng backend `:4001` & `:4002` giữa lúc đang phục vụ), hệ thống đạt **10/10 PASS, 0ms gián đoạn dịch vụ**, độ trễ phản hồi trung bình **3.31ms**.
  2. **Miễn nhiễm Fuzzing & DoS HTTP:** Đạt **338/338 Chaos Fuzzer PASS (0 HTTP 500, 0 crash)** nhờ kiểm soát chặt kích thước payload (`413 Payload Too Large`), từ chối `JSON null`/sai kiểu (`400 Bad Request`), Rate Limiter (`429 Too Many Requests`), chặn SSRF 20 biến thể IP nội bộ/hex/thập phân, và bộ 7 tiêu đề bảo mật `OWASP_SECURITY_HEADERS`.
  3. **Phục hồi dữ liệu bền vững (Crash-Safe WAL):** Nhật ký Guardian Audit, TAXII 2.1, Hồ sơ Pháp lý Ed25519 và Telemetry đều ghi append-only xuống **Write-Ahead Log (`.jsonl`)** và tự kiểm chứng chuỗi băm SHA-256 ngay khi khởi động lại.
- **Dẫn chứng thực tế:** `security-qa/reports/EXECUTIVE_AUDIT_SUMMARY.md` (**575/575 PLATINUM = 80 Red-Team + 147 Live E2E + 338 Chaos Fuzzer + 10 Chaos Backend-Kill**), `SECURITY_20POINT_AUDIT_REPORT.md` (**20/20 PASS**).
