# Máy 2 (Nhân) — `/services/ai-defense/`
- **Nhánh Git:** `feat/m2-ai-defense`
- **Port:** `4001`
- **Nhiệm vụ chính:**
  1. `POST /api/v1/defense/inspect-prompt`: LLM Security Gateway (Chặn Direct/Indirect Prompt Injection, Jailbreak, System Leak & tự động Redact PII chuẩn Nghị định 13/2023).
  2. `POST /api/v1/defense/fact-check`: RAG Fact-Checker đối chiếu kho tri thức chính thống (Bộ Công An, NHNN, NCSC).
- **Tài nguyên có sẵn:** Import trực tiếp `redactPiiForLlm`, `scanPromptInjectionBaseline`, `enforceRiskFloor` từ `@hackathon/security-core`.
