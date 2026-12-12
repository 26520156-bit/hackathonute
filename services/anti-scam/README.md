# Máy 3 (Quân) — `/services/anti-scam/`
- **Nhánh Git:** `feat/m3-anti-scam`
- **Port:** `4002`
- **Nhiệm vụ chính:**
  1. `POST /api/v1/scam/analyze-message`: Phân tích tin nhắn / hội thoại lừa đảo (mạo danh Công an, Shipper, CTV chốt đơn, OTP).
  2. `POST /api/v1/scam/analyze-url`: Kiểm tra link Phishing, Typosquatting 13+ ngân hàng & cơ quan VN, phát hiện link tải `.apk` độc hại.
  3. `POST /api/v1/scam/analyze-receipt`: Vision/OCR + EXIF/ELA Forensics soi ảnh biên lai chuyển khoản giả.
