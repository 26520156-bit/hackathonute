# Máy 5 (Kha) — `/security-qa/`
- **Nhánh Git:** `feat/m5-redteam-qa`
- **Nhiệm vụ chính:**
  1. `redteam/run-redteam-suite.ts`: Bộ kịch bản Automated AI Red Teaming kiểm thử Prompt Injection, Homoglyph/Zero-width evasion, PII leak, Phishing APK.
  2. `scanners/owasp-probe.sh`: Script kiểm thử lỗ hổng hạ tầng (Nmap port/header audit, OWASP scanner probe `/.env`, `/.git`, Burp Suite fuzzing payloads).
  3. `docker-compose.yml`: Chạy tích hợp toàn bộ 3 service (`:3000`, `:4001`, `:4002`) chỉ bằng 1 lệnh `docker compose -f security-qa/docker-compose.yml up`.
