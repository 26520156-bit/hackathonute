# Kết quả kiểm thử trợ lý AI an ninh mạng

Tệp này do `npm --workspace=@hackathon/ai-security-assistant run test` tự viết lại sau mỗi lần chạy.

- Ngày chạy: 12/12/2026
- Máy: 13th Gen Intel(R) Core(TM) i9-13900HX, 32 luồng, Node v24.20.0, win32
- Kiểm thử: **326/326 đạt**

| Nhóm | Số kiểm tra |
| --- | --- |
| Che thông tin cá nhân | 32 |
| Chặn prompt injection | 18 |
| Kiểm tra đầu ra theo luồng | 22 |
| Nhận ý định và gọi công cụ | 21 |
| Dịch vụ nội bộ và sàn rủi ro | 7 |
| AI thật theo luồng, năm nhà cung cấp | 59 |
| Kiểm tra kết nối và chọn nhà cung cấp | 10 |
| Trả lời khi không có mạng, chế độ chống lừa đảo | 26 |
| Trả lời khi không có mạng, chế độ an ninh AI | 14 |
| Luật và nội dung | 8 |
| Luồng SSE | 7 |
| HTTP và bảo mật | 49 |
| Giới hạn tốc độ | 5 |
| Bộ nhớ, WAL và xuất biên bản | 20 |
| Giao diện | 22 |
| Chạy bền 1.500 yêu cầu | 6 |

## Chạy bền

1500 yêu cầu chat, 40 luồng song song, một phần ba qua SSE. Trả lời bằng kiến thức sẵn có, mọi lượt đều ghi xuống đĩa trước khi trả về.

| Chỉ số | Kết quả |
| --- | --- |
| Lỗi | 0 |
| Tốc độ | 399 yêu cầu mỗi giây |
| p50 | 92.1 ms |
| p95 | 156.1 ms |
| p99 | 177.5 ms |
| Bộ nhớ tăng thêm | 23.2 MB |

## Phạm vi

- Năm nhà cung cấp AI được thử bằng máy chủ giả chạy tại chỗ, đúng định dạng luồng của từng nơi. Bộ kiểm thử không gọi AI thật.
- Dịch vụ nội bộ cổng 4001, 4002, 4010, 4011 cũng là bản giả. Bản giả luôn trả lời "an toàn" để kiểm tra sàn rủi ro.
- Micro và giọng đọc phụ thuộc trình duyệt, bộ kiểm thử chỉ soi mã nguồn.
