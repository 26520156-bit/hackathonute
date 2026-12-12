# VN AI Shield 2026 — Chrome Extension (Manifest V3)

Tiện ích trình duyệt thực tế cài trực tiếp trên **Google Chrome / Microsoft Edge** để trình diễn sống trước Ban Giám Khảo.

## Cách cài đặt (10 giây)
1. Mở Chrome/Edge và truy cập `chrome://extensions/` (hoặc `edge://extensions/`).
2. Bật chế độ **Developer mode** (Chế độ dành cho nhà phát triển) ở góc phải trên.
3. Chọn **Load unpacked** (Tải tiện ích đã giải nén) và chọn thư mục:
   `services/anti-scam/chrome-extension/`

## 3 Tính năng trình diễn sống
1. **Real-Time Anti-Phishing Banner:** Mỗi khi mở tab mới, tiện ích tự động gọi `POST http://localhost:4002/api/v1/scam/analyze-url` (có sẵn bộ luật fallback offline nếu tắt server). Nếu phát hiện trang giả mạo ngân hàng/VNeID hoặc link `.APK`, thanh cảnh báo ĐỎ toàn màn hình sẽ bật ngay trên đầu trang.
2. **Right-Click Quét Tin Nhắn Lừa Đảo:** Bôi đen đoạn chat trên Zalo Web / Messenger / Gmail -> chuột phải chọn **"AI Shield: Quét Lừa Đảo"** -> gọi `:4002/api/v1/scam/analyze-message` và hiển thị thẻ kết quả nổi góc phải.
3. **PII Guard trước khi dán vào AI (ChatGPT/Claude/Gemini):** Mở Popup tiện ích, dán văn bản chứa CCCD/SĐT/STK/API Key và nhấn **"Quét & Che PII (:4001)"** để làm sạch dữ liệu chuẩn Nghị định 13/2023/NĐ-CP rồi sao chép bản sạch.
