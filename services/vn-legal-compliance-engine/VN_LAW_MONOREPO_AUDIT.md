🤖 Báo cáo kiểm toán pháp lý do hệ thống AI LegalTech (M3 — Antigravity Pro) khởi tạo dựa trên bộ quy chuẩn và sổ đối chiếu Công báo của kho mã nguồn mở `mhfed/vn-law-check` (cập nhật 21/11/2026). Đây là công cụ hỗ trợ rà soát kỹ thuật – pháp lý ban đầu, **không thay thế** tư vấn pháp lý chính thức của luật sư hoặc cơ quan quản lý nhà nước.

# BÁO CÁO KIỂM TOÁN PHÁP LÝ CHÉO TOÀN MONOREPO (M1 – M5)

- **Ngày kiểm toán:** 12/12/2026
- **Nguồn đối chiếu pháp luật:** `mhfed/vn-law-check` (Cập nhật Công báo ngày 21/11/2026; tuổi dữ liệu < 1 tháng — còn hiệu lực rà soát) kết hợp hệ thống văn bản chuyên ngành Ngân hàng (NHNN), Hình sự & Tố tụng Hình sự (BLHS/BLTTHS), Căn cước 2023 và Viễn thông.
- **Phạm vi kiểm toán (Read-Only Cross-Audit):** `contracts/`, `shared/security-core/`, `services/ai-defense/`, `services/mcp-security-gateway/`, `services/anti-scam/`, `services/threat-intel-exchange/`, `apps/web-dashboard/`, `apps/bot-gateway/`, `apps/enterprise-sandbox/`, `security-qa/`.
- **Phạm vi trực tiếp vá mã nguồn:** Chỉ chỉnh sửa trong lãnh thổ M3 (`services/vn-legal-compliance-engine/`, `services/anti-scam/` trừ `src/intel-hub/`, `services/threat-intel-exchange/`). Các phát hiện ngoài M3 chỉ ghi nhận khuyến nghị rõ `file:line`.

---

## 1. Các Nguyên Tắc & Văn Bản Chuyển Tiếp 2026 Kế Thừa Từ `mhfed/vn-law-check`

1. **Nguyên tắc rà soát trung thực (Anti-Hallucination Legal Principle):**
   - Không khẳng định dứt khoát "vi phạm/không vi phạm pháp luật"; luôn phân loại theo 4 mức chuẩn: 🔴 Cần xử lý ngay · 🟡 Nên cải thiện · 🟢 Đạt yêu cầu · ⚪ Không áp dụng.
   - Mọi trích dẫn bắt buộc kèm số hiệu văn bản + ngày hiệu lực + số điều/khoản đã xác minh; mục chưa đối chiếu toàn văn ghi rõ `CHƯA XÁC MINH`.
   - Mức phạt hành chính chỉ lấy từ bảng đối chiếu Công báo (chủ yếu **Nghị định 330/2026/NĐ-CP** và **Nghị định 87/2026/NĐ-CP**), phân biệt rõ **Tổ chức** vs **Cá nhân / Hộ kinh doanh (bằng 1/2 mức của tổ chức theo khoản 1 Điều 7 & khoản 3 Điều 2 NĐ 330/2026)**; tuyệt đối không dùng nhầm con số dự thảo "2 tỷ đồng" của Luật AI hoặc gán nhầm trần "5% doanh thu" cho lỗi ngoài chuyển dữ liệu xuyên biên giới.
2. **Bảng Chuyển Tiếp Văn Bản Quy Phạm Pháp Luật Việt Nam Trọng Yếu (Cập nhật 2026):**

| Lĩnh vực | Văn bản CŨ (Đã hết hiệu lực / Chuyển tiếp) | Văn bản HIỆN HÀNH (2024–2026) | Ngày hiệu lực | Căn cứ thay thế |
| --- | --- | --- | --- | --- |
| **Bảo vệ dữ liệu cá nhân** | Nghị định 13/2023/NĐ-CP *(hết hiệu lực 01/01/2026)* | **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** + **NĐ 356/2025/NĐ-CP** + **NĐ 330/2026/NĐ-CP** (xử phạt) | 01/01/2026 (NĐ 330: 19/08/2026) | Khoản 2 Điều 42 NĐ 356/2025/NĐ-CP |
| **An ninh mạng** | Luật ANM 2018 (24/2018/QH14) & Luật ATTTM 2015 (86/2015/QH13) *(hết hiệu lực 01/07/2026)*; NĐ 53/2022 *(chuyển tiếp Điều 31 NĐ 333)* | **Luật An ninh mạng số 116/2025/QH15** + **NĐ 333/2026/NĐ-CP** | 01/07/2026 (NĐ 333: 19/08/2026) | Khoản 2 Điều 44 Luật 116/2025/QH15 |
| **Trí tuệ nhân tạo (AI)** | *(Chưa có luật chuyên ngành trước 2026)* | **Luật Trí tuệ nhân tạo số 134/2025/QH15** + **NĐ 142/2026/NĐ-CP** + **QĐ 33/2026/QĐ-TTg** | 01/03/2026 (NĐ 142: 01/05/2026) | Điều 34, 35 Luật 134/2025/QH15 |
| **Thương mại điện tử** | NĐ 52/2013/NĐ-CP & NĐ 85/2021/NĐ-CP *(hết hiệu lực 01/07/2026)*; NĐ 43/2017 | **Luật Thương mại điện tử số 122/2025/QH15** + **NĐ 248/2026/NĐ-CP** + **NĐ 37/2026/NĐ-CP** | 01/07/2026 (NĐ 37: 23/01/2026) | Khoản 3 Điều 52 NĐ 248/2026/NĐ-CP |
| **Giao dịch điện tử** | Luật GDĐT 51/2005/QH11 *(hết hiệu lực 01/07/2024)* | **Luật Giao dịch điện tử số 20/2023/QH15** + **NĐ 23/2025/NĐ-CP** | 01/07/2024 (NĐ 23: 10/04/2025) | Điều 52 Luật 20/2023/QH15 |
| **Căn cước công dân** | Luật CCCD 59/2014/QH13 *(hết hiệu lực 01/07/2024)*; TT 07/2016/TT-BCA | **Luật Căn cước số 26/2023/QH15** + **NĐ 70/2024/NĐ-CP** + **TT 17/2024/TT-BCA** | 01/07/2024 | Điều 45 Luật 26/2023/QH15 |
| **Ngân hàng & Bảo mật trực tuyến** | Thông tư 35/2016/TT-NHNN *(hết hiệu lực 01/01/2025)*; Luật Các TCTD 2010 | **Luật Các TCTD 32/2024/QH15** + **QĐ 2345/QĐ-NHNN** + **TT 17/2024/TT-NHNN** + **TT 50/2024/TT-NHNN** | 01/07/2024 – 01/01/2025 | Điều 56 TT 50/2024/TT-NHNN |
| **Bảo vệ người tiêu dùng** | Luật BVQLNTD 59/2010/QH12 *(hết hiệu lực 01/07/2024)* | **Luật BVQLNTD số 19/2023/QH15** + **NĐ 55/2024/NĐ-CP** + **NĐ 98/2020 sửa bởi NĐ 24/2025** | 01/07/2024 (NĐ 24: 21/02/2025) | Điều 79 Luật 19/2023/QH15 |
| **Quảng cáo & Internet** | NĐ 38/2021, NĐ 181/2013, NĐ 70/2021, NĐ 72/2013 *(đều đã bị thay thế)* | **Luật Quảng cáo sửa đổi 75/2025/QH15** + **NĐ 342/2025** + **NĐ 87/2026** + **NĐ 147/2024** | 25/12/2024 – 15/05/2026 | Điều 32 NĐ 342/2025; Điều 93 NĐ 87/2026 |
| **Hình sự & Tố giác** | *(Đang có hiệu lực)* | **BLHS 2015 (sửa 2017)** Điều 174, 289, 290, 291 + **BLTTHS 2015** Điều 99, 144–146 + **NĐ 91/2020/NĐ-CP** | Hiện hành | — |

---

## 2. Bảng Đối Chiếu Pháp Lý Từng Module Trong Monorepo (M1 – M5)

| Module / Máy | Vị trí `file:line` đã rà soát | Đánh giá | Nội dung phát hiện đối chiếu theo `vn-law-check` | Trạng thái xử lý |
| --- | --- | --- | --- | --- |
| **M1** (`shared/security-core` & `contracts`) | `AGENT_RULES.md:55`, `shared/security-core/src/http-hardening.ts:257`, `shared/security-core/src/pii-masking.ts` | 🟢 Kỹ thuật đạt / 🟡 Số hiệu cũ | Che PII trước LLM và ghi log sạch đạt chuẩn kỹ thuật bảo vệ dữ liệu; tuy nhiên chú thích chỉ ghi **NĐ 13/2023/NĐ-CP** (hết hiệu lực 01/01/2026). Cần bổ sung dẫn chiếu **Luật 91/2025/QH15 & NĐ 356/2025/NĐ-CP**. | Read-Only (khuyến nghị M1 cập nhật chú thích) |
| **M2** (`services/ai-defense`) | `services/ai-defense/src/knowledge-base.ts:113-121`, `src/rag-fact-checker.ts:191`, `src/policy-engine.ts:35` | 🟢 Đạt chuẩn | Ngưỡng sinh trắc học **QĐ 2345/QĐ-NHNN** (> 10 triệu/lần, > 20 triệu/ngày) và **Thông tư 50/2024/TT-NHNN** (thay TT 35/2016) trích dẫn chính xác, chống hallucination 5tr vs 10tr hiệu quả. | Đạt chuẩn |
| **M2** (`services/ai-defense`) | `services/ai-defense/src/knowledge-base.ts:168-189`, `src/enterprise-suite/dlp-document-scanner.ts:295-419`, `src/enterprise-suite/compliance-report.ts:9,235-255` | 🔴 Cần cập nhật văn bản hết hiệu lực | Vẫn viện dẫn **Điều 2.3, 2.4, Điều 25 NĐ 13/2023/NĐ-CP** làm nguồn chính đang có hiệu lực. Theo `vn-law-check`, NĐ 13/2023 đã hết hiệu lực từ 01/01/2026 — cần cập nhật sang **Điều 4 NĐ 356/2025** (dữ liệu nhạy cảm mở rộng gồm thẻ ngân hàng, định danh điện tử, hành vi mạng), **Điều 20 Luật 91/2025** (chuyển xuyên biên giới — Mẫu 09), **Điều 21** (DPIA), **Điều 23** (báo sự cố 72h — Mẫu 08) và thêm nhãn minh bạch **Luật AI 134/2025/QH15 Điều 11**. | Read-Only (khuyến nghị M2 cập nhật kho RAG & báo cáo) |
| **M3** (`services/anti-scam/forensics-v2/cccd-math-validator.ts`) | `services/anti-scam/forensics-v2/cccd-math-validator.ts:3-4,267` | 🔴 Đã vá trực tiếp | Trước khi vá chỉ dẫn **Thông tư 07/2016 & 59/2021/TT-BCA** và **NĐ 13/2023**. Đã vá cập nhật chính xác **Luật Căn cước số 26/2023/QH15** (hiệu lực 01/07/2024), **NĐ 70/2024/NĐ-CP**, **Luật BVDLCN 91/2025/QH15 & NĐ 356/2025** (kế thừa NĐ 13/2023) và bổ sung tự kiểm tra pháp lý `POST /api/v1/scam/v3/legal-selfcheck`. | **ĐÃ VÁ TRỰC TIẾP (M3)** |
| **M3** (`services/anti-scam/forensics-v2/pdf-summons-forensics.ts`) | `services/anti-scam/forensics-v2/pdf-summons-forensics.ts:410` | 🔴 Đã vá trực tiếp | Trước khi vá chỉ dẫn NĐ 30/2020/NĐ-CP. Đã vá bổ sung dẫn chiếu **Luật Giao dịch điện tử 20/2023/QH15** (Điều 8–12, 22–23), **NĐ 23/2025/NĐ-CP** (chữ ký số chuyên dùng công vụ) và **Điều 99 BLTTHS 2015** (giá trị chứng cứ của dữ liệu điện tử). | **ĐÃ VÁ TRỰC TIẾP (M3)** |
| **M3** (`services/anti-scam/src/index.ts` & `v3-killchain/`) | `services/anti-scam/src/index.ts:1490` + mới `v3-killchain/*` | 🟢 Đã nâng cấp V3 | Đã bổ sung **Ma trận 55+ Thương hiệu & Cổng `.gov.vn` (0% FPR)**, **Tương quan Chuỗi sát thương 5 giai đoạn** ánh xạ thẳng sang **BLHS Điều 174 / 290 / 291** & **Evidence Bundle SHA-256** tương thích cổng pháp lý `:4010`. | **ĐÃ TRIỂN KHAI (M3)** |
| **M3** (`services/threat-intel-exchange`) | `services/threat-intel-exchange/src/stix-seed-120.ts:6,58,239`, `src/taxii-server.ts:257`, `public/index.html:16,222` | 🔴 Đã vá trực tiếp | Trước khi vá chỉ ghi "tuân thủ Nghị định 13", thiếu bộ lọc chặn PII thô trước khi phát tán STIX 2.1, thiếu nhãn lưu trữ nội địa và thiếu đồng hồ SLA 72 giờ. Đã vá tạo `src/legal-retention-policy.ts`, chặn PII thô (CCCD/SĐT/họ tên thật) theo **Luật 91/2025 Điều 7, 9, 16 (kế thừa NĐ 13)**, gắn nhãn `VN_LOCALIZATION_ND53` (**Luật ANM 116/2025 & NĐ 333/2026, kế thừa NĐ 53/2022**), mở `GET /api/v1/taxii/legal-compliance-status` với đồng hồ SLA 72 giờ. | **ĐÃ VÁ TRỰC TIẾP (M3)** |
| **M4** (`apps/web-dashboard`, `apps/bot-gateway`, `apps/enterprise-sandbox`) | `apps/web-dashboard/src/resilient-client.ts:113`, `apps/bot-gateway/src/adapters/enterprise-chat-bot.ts:79`, `apps/enterprise-sandbox/src/ecosystem-client.ts:250,678` | 🟢 Kỹ thuật QĐ 2345 đạt / 🟡 Thiếu nhãn AI & Luật 91/2025 | Bắt lỗi hallucination QĐ 2345 (5tr vs 10tr) và che PII trên bot Telegram/Sandbox đạt chuẩn kỹ thuật tốt; cần bổ sung nhãn nhận diện tương tác AI rõ ràng theo **Điều 11 Luật Trí tuệ nhân tạo 134/2025/QH15 & Điều 18 NĐ 142/2026/NĐ-CP** và cập nhật tên văn bản **Luật 91/2025 + NĐ 356/2025**. | Read-Only (khuyến nghị M4) |
| **M5** (`security-qa`) | `security-qa/enterprise-sre-suite/board-governance-exporter.ts:16,227,235-261` | 🟢 Quy trình 72h & DPIA tốt / 🟡 Cập nhật Biểu mẫu 08 & Luật 91/2025 | Kiểm tra Zero-Raw-PII, đồng hồ 72 giờ và gói bằng chứng QĐ 2345/TT50 rất chặt chẽ; cần bổ sung chuyển tiếp từ **Điều 23/24 NĐ 13/2023 (Mẫu 03)** sang **Điều 21/23 Luật 91/2025 & NĐ 356/2025 (Mẫu 08 cho báo vi phạm 72h, Mẫu 09 cho chuyển xuyên biên giới)** và khung phạt **NĐ 330/2026/NĐ-CP** (Điều 54 khoản 3: 40–60 triệu cho tổ chức chậm báo 72h). | Read-Only (khuyến nghị M5) |

---

## 3. Giới Hạn & Khuyến Nghị Pháp Lý (Theo `mhfed/vn-law-check/DISCLAIMER.md`)

1. Các con số khung xử phạt trích dẫn trong báo cáo này và tại dịch vụ `:4010` được đối chiếu với bảng đã xác minh Công báo ngày 21/11/2026 trong `mhfed/vn-law-check` (chủ yếu **NĐ 330/2026/NĐ-CP**, **NĐ 87/2026/NĐ-CP**, **BLHS 2015 sửa đổi 2017**). Các điều khoản thuộc nguồn thứ cấp hoặc chưa ban hành nghị định xử phạt riêng (như **Luật AI 134/2025/QH15** và **Luật TMĐT 122/2025/QH15**) đều được đánh dấu rõ ràng `CHƯA XÁC MINH` — tuyệt đối không suy đoán số tiền phạt.
2. Doanh nghiệp cần tra cứu lại tình trạng hiệu lực văn bản gốc tại `vbpl.vn` hoặc `thuvienphapluat.vn` và tham vấn luật sư chuyên ngành trước khi nộp hồ sơ hành chính (Mẫu 08, Mẫu 09, hồ sơ Bộ Công Thương) hoặc đơn tố giác hình sự chính thức.
