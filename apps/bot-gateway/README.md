# @hackathon/bot-gateway — Multi-Channel Anti-Scam & Family Guardian Bot Platform (Port 4003)

Nền tảng Bot phòng chống lừa đảo cho người dân (Telegram, Zalo OA v3) kết hợp hệ thống **Vòng Tay Gia Đình** (cảnh báo kép 2 điện thoại cho Ba/Mẹ & Con cái) và **Enterprise AI-DLP Bot** (Slack, Discord).

## Chạy nhanh

```powershell
# Chạy Bot Gateway ở Port 4003
npm.cmd --workspace=@hackathon/bot-gateway run dev

# Chạy bộ kiểm thử 150+ ca + Benchmark 1.000 tin nhắn
npm.cmd --workspace=@hackathon/bot-gateway run test
```

## Cắm Token chạy thật trong 30 giây

```powershell
$env:TELEGRAM_BOT_TOKEN="<BotFather Token>"
$env:TELEGRAM_POLLING="1"
$env:TELEGRAM_WEBHOOK_SECRET="<Chuỗi bí mật Webhook>"
$env:ZALO_OA_ACCESS_TOKEN="<Zalo OA Access Token>"
$env:ZALO_OA_SECRET="<Zalo OA Secret Key>"
$env:SLACK_SIGNING_SECRET="<Slack Signing Secret>"
npm.cmd --workspace=@hackathon/bot-gateway run dev
```

Mở giao diện trình diễn 2 điện thoại song song & kiểm tra chữ ký HMAC tại: `http://localhost:4003`.
