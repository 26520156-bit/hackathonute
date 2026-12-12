# VN AI Shield 2026 v2.0 — Chrome Extension (Manifest V3)

Tiện ích trình duyệt thực tế cài trực tiếp trên **Google Chrome / Microsoft Edge** để trình diễn sống trước Ban Giám Khảo.

## Cách cài đặt (10 giây)
1. Mở Chrome/Edge và truy cập `chrome://extensions/` (hoặc `edge://extensions/`).
2. Bật chế độ **Developer mode** ở góc phải trên.
3. Chọn **Load unpacked** và chọn thư mục: `services/anti-scam/chrome-extension/`.
4. Mở trực tiếp file `test-phishing-page.html` trên Chrome để trình diễn ngay cả 3 tính năng sống!

## 3 Tính năng trình diễn sống v2.0
1. **Real-Time Anti-Phishing Banner:** Tự động gửi URL tab đang mở về `POST http://localhost:4002/api/v1/scam/analyze-url` (có fallback offline). Nếu phát hiện trang giả mạo ngân hàng/VNeID hoặc `.APK`, lập tức chèn Banner ĐỎ toàn màn hình phía trên trang web.
2. **Right-Click Quét Tin Nhắn Lừa Đảo:** Bôi đen đoạn chat trên Zalo Web / Messenger / Gmail -> chuột phải chọn **"AI Shield: Quét Lừa Đảo"** -> gọi `:4002/api/v1/scam/analyze-message` và bật thẻ kết quả nổi góc phải.
3. **AI Paste PII Guard (v2.0) trên ChatGPT / Claude / Gemini:** Tự động bắt sự kiện `Ctrl+V` trên `chatgpt.com`, `claude.ai`, `gemini.google.com` -> nếu phát hiện CCCD 12 số, SĐT VN hoặc API Key (`sk-*`, `AIza*`, `AKIA*`), lập tức chặn dán thô và bật thẻ nổi với nút **"1-Click Dán Bản Đã Che PII (Nghị định 13)"** (kết nối `:4001/api/v1/defense/inspect-prompt`).
