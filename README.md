# HACKATHON 2026: AI DEFENSE & ANTI-SCAM (21-Hour Sprint)

Hệ thống phòng thủ AI hai chiều: **Bảo vệ Doanh nghiệp trước tấn công vào LLM/RAG (AI Defense)** & **Bảo vệ Người dân trước lừa đảo công nghệ cao (Anti-Scam)**.

## Kiến trúc Monorepo 5 Máy Song Song (Zero-Conflict)

```text
d:\hackathon\
├── .antigravity/rules.md       # Luật tự động nạp cho Antigravity Agent
├── AGENT_RULES.md              # Luật chơi bắt buộc & tối ưu Token cho cả 5 máy
├── contracts/                  # [CHỈ M1 SỬA] Hợp đồng JSON Schema & TypeScript Types
│   ├── api_schema.json
│   └── types.ts
├── shared/security-core/       # [CHỈ M1 SỬA] Vũ khí bảo mật kế thừa từ trustpay-ai
│   └── src/                    # PII Masking, Prompt Guard, Phishing/APK, Receipt Forensics, Audit Chain
├── services/
│   ├── ai-defense/             # [M2 - Nhân] Port 4001: LLM Firewall & RAG Fact-Checker
│   └── anti-scam/              # [M3 - Quân] Port 4002: Scam SMS/Voice, Link Phishing & Fake Bill OCR
├── apps/
│   └── web-dashboard/          # [M4 - Thiên] Port 3000: Dual-Mode Web UI (Enterprise & Citizen) + Bot Webhook
└── security-qa/                # [M5 - Kha] Automated AI Red Teaming, OWASP/Nmap Probe & Docker Compose
```

## Khởi chạy nhanh
```bash
npm install
npm run dev:m2     # Chạy AI Defense (:4001)
npm run dev:m3     # Chạy Anti-Scam (:4002)
npm run dev:m4     # Chạy Web Dashboard (:3000)
npm run test:m5    # Chạy bộ kiểm thử Automated Red Team
```
