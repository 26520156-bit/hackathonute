# AI Defense Real-Time Security Shield (VS Code Extension)

Tiện ích mở rộng bảo mật AI thời gian thực cho Visual Studio Code, cảnh báo trực tiếp ngay khi lập trình viên viết mã:

## Tính năng chính
1. **Phát hiện Bí mật & PII Nghị định 13/2023 cứng trong mã nguồn:** Bắt OpenAI/Stripe/AWS/GitHub API Key, Private Key PEM, Database Connection URI có mật khẩu và số CCCD 12 số — kèm Quick Fix chuyển sang biến môi trường (`process.env.*`).
2. **Kiểm toán System Prompt yếu (Prompt SAST Grade D–F):** Phát hiện System Prompt chèn thẳng `{{userInput}}` / `${userInput}` thiếu cách ly, cung cấp **Quick Fix 1-click** tự động bọc `<untrusted_user_input>` XML Sandbox, luật bất biến chống jailbreak và nhúng sẵn Canary Token.
3. **Chống AI Slopsquatting / Typosquatting:** Bắt các gói ảo do LLM bịa ra (`axois`, `lodashs`, `reqeusts`, `expresss`, `crypto-js-fix`, `pyyaml-utils`...) kèm Quick Fix đổi về tên gói chính hãng.

## Biên dịch độc lập
```bash
cd services/ai-defense/ecosystem-kits/vscode-extension
npm run compile
```
