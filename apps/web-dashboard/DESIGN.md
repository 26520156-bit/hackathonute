# Thiết kế dashboard AI Defense & Anti-Scam

Tài liệu này chốt hệ màu, chữ, bố cục và cách viết. Sửa giao diện thì sửa theo đây; muốn làm khác thì sửa tài liệu trước.

## Hướng thiết kế

- **Sản phẩm.** Giúp người Việt biết một tin nhắn, cuộc gọi hay biên lai có phải lừa đảo không, và giúp doanh nghiệp canh hệ thống AI của mình.
- **Tính cách.** Bình tĩnh, nói thẳng, kiên nhẫn. Người đang hoảng vì bị dọa phải đọc được ngay.
- **Thế giới.** Quầy giao dịch, phiếu giấy, chữ ký mực xanh. Từ đó ra nền giấy xám rất nhạt và màu nhấn mực xanh.
- **Khoảnh khắc đáng nhớ.** Câu trả lời. Nửa phải của bàn làm việc đổi nền và hiện một câu lớn: "Dừng lại", "Cẩn thận" hoặc "Chưa thấy nguy hiểm". Mọi thứ khác giữ im lặng.
- **Chi tiết riêng.** Bàn kiểm tra hai nửa: bên trái đưa thứ đáng ngờ vào, bên phải nhận câu trả lời, ngăn bằng một đường kẻ mảnh. Mọi công cụ dùng chung khuôn này.

## Lỗi của bản cũ

| Dấu hiệu | Cách sửa |
| --- | --- |
| Nền đen xanh, viền và nút phát sáng, gradient tím sang xanh | Một dải màu trung tính, một màu nhấn, viền mảnh |
| 10 nút viên thuốc trên đầu trang, chiếm 2 hàng | Header một hàng, phần trình diễn gom vào menu "Công cụ demo" |
| 11 thẻ người dân và 7 thẻ doanh nghiệp, mỗi thẻ chứa 3 đến 6 công cụ | 9 mục mỗi chế độ, chia 3 nhóm, mỗi lúc chỉ mở 1 công cụ |
| Kết quả nằm dưới màn hình đầu | Kết quả hiện ngay bên phải ô nhập |
| Emoji làm biểu tượng, chữ in hoa, dấu chấm than | Một bộ biểu tượng nét mảnh, viết như nói chuyện |
| Địa chỉ API đặt trên tiêu đề mỗi thẻ | Chuyển vào "Chi tiết kỹ thuật" |
| Số liệu mô phỏng ghi là dữ liệu sống | Ghi rõ "mô phỏng" |

## Màu

Nền, thẻ, viền và chữ luôn trung tính. Màu chỉ xuất hiện khi có nghĩa.

| Vai trò | Sáng ấm (`#FAFAF8`) | Tối Obsidian (`#0A0B0E`) |
| --- | --- | --- |
| Nền trang `--canvas` | `#FAFAF8` | `#0A0B0E` |
| Bề mặt `--surface` | `#FFFFFF` | `#12141A` |
| Viền mảnh `--line` | `#E6E4DF` | `#242834` |
| Chữ chính `--ink` | `#111827` | `#F0F2F5` |
| Chữ phụ `--ink-2` | `#4B5563` | `#B0B7C6` |
| Mực xanh `--accent` | `#1E4F8F` | `#8DB4E8` |
| An toàn `--safe` | `#059669` | `#34C08E` |
| Cẩn thận `--warn` | `#D97706` | `#E5A23D` |
| Nguy hiểm `--danger` | `#DC2626` | `#EF6B62` |

- Trang giới thiệu điện ảnh toàn màn hình đặt tách biệt tại `GET /landing` (`public/landing.html`, nền đen `#000000`, video nền CloudFront, chữ Inter + Instrument Serif italic, không chen video vào màn hình làm việc `/`).
- Nút hành động chính và thanh chuyển chế độ dùng vi tương tác rút trích từ `Seokwoooo/lucian-uxui` (MIT): specular liquid-glass sheen khi hover, spring press `scale(0.985)` và sliding pill indicator mượt, tự tắt khi `prefers-reduced-motion: reduce`.

- Màu nhấn chỉ dùng cho nút hành động chính, mục đang chọn và viền focus.
- Đỏ chỉ xuất hiện khi có nguy cơ thật, kể cả trên nút. Nút giả lập tấn công là nút thường.
- `#059669` và `#D97706` trên nền trắng không đủ tương phản 4,5:1 cho chữ. Chữ dùng bản đậm hơn (`--safe-ink`, `--warn-ink`, `--danger-ink`), màu gốc dành cho biểu tượng và vạch.
- Trạng thái luôn có chữ đi kèm, không chỉ dựa vào màu.
- Không gradient giữa hai màu, không phát sáng, không nền đen tuyền.

## Chữ

- Giao diện: Be Vietnam Pro, dự phòng Inter và Segoe UI. Phông này vẽ riêng cho dấu tiếng Việt. Tệp nằm trong `public/fonts/` (giấy phép OFL) vì CSP chặn Google Fonts.
- Mã nguồn, mã băm, số tài khoản: JetBrains Mono. Không dùng cho nhãn.
- Độ đậm 400, 500, 600. Phân cấp bằng cỡ và màu.

| Vai trò | Cỡ / dòng |
| --- | --- |
| Câu trả lời | 34 / 1.15 |
| Tên trang | 26 / 1.25 |
| Tiêu đề nhỏ | 16 / 1.5 |
| Nội dung | 16 / 1.6, không bao giờ dưới 15 |
| Chú thích | 14 / 1.5 |

Viết hoa chữ đầu câu. Không in hoa toàn bộ, không giãn chữ.

## Bố cục

```
┌ Tên sản phẩm      [ Người dân | Doanh nghiệp ]     Live 3/3  Sáng/Tối  VI/EN  Công cụ demo ┐
├───────────────┬────────────────────────────────────────────────────────────────────────────┤
│ Nhóm việc     │ Tên trang                                                                  │
│   Mục đang mở │ Một câu nói rõ trang này giúp gì                                           │
│   Mục         │ Công cụ 1   Công cụ 2   Công cụ 3                                          │
│   Mục         │ Thử nhanh: ví dụ, ví dụ                                                    │
│ Nhóm việc     │ ┌ Đưa vào ──────────────────┬ Câu trả lời ───────────────────────────────┐ │
│   ...         │ │                           │ Dừng lại                                   │ │
│               │ │ [Kiểm tra]                │ Việc cần làm ngay, rồi mới tới vì sao      │ │
│               │ └───────────────────────────┴────────────────────────────────────────────┘ │
│               │ Chi tiết kỹ thuật (đóng sẵn)                                               │
└───────────────┴────────────────────────────────────────────────────────────────────────────┘
```

- Sidebar 264px. Dưới 1000px sidebar thành ngăn kéo, bàn kiểm tra xếp dọc.
- Sidebar chia 4 nhóm mỗi chế độ, chỉ nhóm đầu mở sẵn. Mở trang từ đâu thì nhóm chứa nó cũng tự mở. Trên cùng có nút hướng dẫn và ô tìm nhanh.
- Tên, từ khóa tìm, "khi nào dùng" và ba bước của mỗi trang nằm ở bảng `FEATURES` trong `public/user-guide.js`. Thêm trang mới thì thêm một dòng ở đó.
- Không tự bật hộp thoại lúc tải trang. Lời chào lần đầu nằm trong trang và ẩn hẳn sau khi bấm "Đã hiểu".
- Khoảng cách theo lưới 4px. Trong nhóm nhỏ hơn giữa các nhóm.
- Bo góc theo cỡ: thẻ nhãn 6, ô nhập và nút 8, bàn kiểm tra 12.
- Một lớp khung. Không đặt thẻ trong thẻ, bên trong chia bằng khoảng trống và đường kẻ.
- Bóng đổ chỉ dành cho lớp nổi thật (menu, ngăn chat).

## Thành phần

- **Nút.** Cao 44px. Mỗi công cụ một nút chính, tên nút nói đúng việc sẽ xảy ra.
- **Đang chạy.** Nút bị khóa và hiện vòng quay, chữ giữ nguyên để không nhảy bố cục.
- **Trống.** Nửa phải luôn nói bước tiếp theo, không để khoảng trắng câm.
- **Lỗi.** Nói chuyện gì xảy ra và cách sửa, hiện ở góc màn hình.
- **Kết quả.** Thứ tự cố định: câu trả lời, việc cần làm, vì sao, chi tiết kỹ thuật.
- **Chi tiết kỹ thuật.** Đóng sẵn. Chứa dịch vụ đã trả lời, độ trễ, mã băm và JSON gốc cho Ban Giám khảo.
- **Khóa AI.** Một nút `#btnOpenAiKeyHub`, nhập một lần dùng cho mọi tính năng. Có khóa thì hiện chấm xanh và tên hãng. Lưu và đồng bộ ở `public/ai-key-sync.js`, app con giữ bản chép, sửa xong chạy `build:detector`. Không đưa khóa vào localStorage, log hay địa chỉ.
- **Khiên nhập liệu.** Mặc định tắt. Hỏi ALLOW hoặc DENY, nút an toàn đứng trước, chỉ hiện bản đã che. Không xác thực được thì giữ lại, không cho qua.
- **Biểu đồ.** Màu nguy hiểm cho phần cần chú ý, còn lại dùng các nấc trung tính.

## Chuyển động

Một đường cong `cubic-bezier(0.22, 1, 0.36, 1)`, 120 đến 200ms. Chỉ dùng để trả lời thao tác. Tắt hết khi người dùng bật giảm chuyển động.

## Cách viết

- Viết cho người lần đầu mở trang. Nói việc họ làm được, không nói hệ thống xây thế nào.
- Không chấm than, không emoji, không gạch ngang dài, không từ khoa trương.
- "Chưa thấy nguy hiểm", không viết "An toàn": công cụ không chứng minh được điều đó.
- Dữ liệu mô phỏng phải ghi là mô phỏng.

## Điều không được đổi

- Mọi `id` mà `public/*.js` gọi tới. `npm --workspace=@hackathon/web-dashboard run test` quét tự động.
- Hợp đồng API và đường dẫn `/api/*`.
- Phím tắt Alt+1 đến Alt+6, Alt+W và Esc.

## Nguồn tham khảo

Chỉ đọc tài liệu và áp dụng nguyên tắc, không sao chép mã nguồn.

- [unslop](https://github.com/heydamir/unslop) của Damir Sokolovsky, CC BY 4.0: danh sách dấu hiệu, cách viết hướng thiết kế, thang khoảng cách và chữ.
- [hallmark](https://github.com/Nutlope/hallmark): giữ nguyên phần nối dây khi thiết kế lại, không lồng thẻ, không nhãn in hoa, không mono trang trí.
- [astryx](https://github.com/meta/astryx): một điểm nhấn mỗi nhóm thao tác, hoặc viền hoặc bóng, tương phản cho thành phần không phải chữ.
- [magic-mcp](https://github.com/21st-dev/magic-mcp): thứ tự rà soát giao diện, trạng thái tải, trống và lỗi.
- [hairline](https://github.com/lucasmarkes/hairline): thư viện hình nét mảnh. Chỉ lấy tinh thần một cỡ nét và phân cấp sáng tối của nét, không dùng hình.
