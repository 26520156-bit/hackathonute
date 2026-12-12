# CIS DOCKER BENCHMARK & NIST SP 800-190 COMPLIANCE AUDIT

- **Generated At:** `2026-12-12T06:24:42.270290+00:00`
- **Owner:** Máy 5 (Kha — Principal AppSec & DevSecOps)
- **Audited Files:** 3 Dockerfiles · 1 Compose files · 0 `.dockerignore` files

## Executive Compliance Score

| Metric | Value |
| :--- | :---: |
| **Total Controls Evaluated** | **34** |
| **Passed** | **31/34 (91.18%)** |
| **Failed (Action Required)** | **1** |
| **Warnings (Production Hardening)** | **2** |

## Detailed CIS & NIST SP 800-190 Matrix

| Control | Standard | Target | Check | Status | Severity | Evidence |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `CIS-4.1` | CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4 | `security-qa/docker/Dockerfile.ai-defense` | Container runs as non-root USER | **PASS** | INFO | Non-root user enforced in runtime stage: `USER node`. |
| `CIS-4.6` | CIS Docker Benchmark 4.6 | `security-qa/docker/Dockerfile.ai-defense` | HEALTHCHECK instruction configured | **PASS** | INFO | Native HEALTHCHECK instruction found in runtime stage. |
| `CIS-4.7` | CIS Docker Benchmark 4.7 / NIST SP 800-190 4.1 | `security-qa/docker/Dockerfile.ai-defense` | Pinned minimal base image & multi-stage build | **PASS** | INFO | FROM stages=2 (multi-stage=True), usesLatest=False, untagged=False. |
| `CIS-4.9` | CIS Docker Benchmark 4.9 | `security-qa/docker/Dockerfile.ai-defense` | Use COPY instead of ADD and avoid blanket repo copy | **PASS** | INFO | Uses ADD=False, blanket `COPY .`=False (selective workspace copy enforced=True). |
| `CIS-4.10` | CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3 | `security-qa/docker/Dockerfile.ai-defense` | No secrets or credentials baked into image | **PASS** | INFO | Zero .env/.git/private-key COPY instructions or hardcoded cloud secrets found. |
| `CIS-4.1` | CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4 | `security-qa/docker/Dockerfile.anti-scam` | Container runs as non-root USER | **PASS** | INFO | Non-root user enforced in runtime stage: `USER node`. |
| `CIS-4.6` | CIS Docker Benchmark 4.6 | `security-qa/docker/Dockerfile.anti-scam` | HEALTHCHECK instruction configured | **PASS** | INFO | Native HEALTHCHECK instruction found in runtime stage. |
| `CIS-4.7` | CIS Docker Benchmark 4.7 / NIST SP 800-190 4.1 | `security-qa/docker/Dockerfile.anti-scam` | Pinned minimal base image & multi-stage build | **PASS** | INFO | FROM stages=2 (multi-stage=True), usesLatest=False, untagged=False. |
| `CIS-4.9` | CIS Docker Benchmark 4.9 | `security-qa/docker/Dockerfile.anti-scam` | Use COPY instead of ADD and avoid blanket repo copy | **PASS** | INFO | Uses ADD=False, blanket `COPY .`=False (selective workspace copy enforced=True). |
| `CIS-4.10` | CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3 | `security-qa/docker/Dockerfile.anti-scam` | No secrets or credentials baked into image | **PASS** | INFO | Zero .env/.git/private-key COPY instructions or hardcoded cloud secrets found. |
| `CIS-4.1` | CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4 | `security-qa/docker/Dockerfile.web-dashboard` | Container runs as non-root USER | **PASS** | INFO | Non-root user enforced in runtime stage: `USER node`. |
| `CIS-4.6` | CIS Docker Benchmark 4.6 | `security-qa/docker/Dockerfile.web-dashboard` | HEALTHCHECK instruction configured | **PASS** | INFO | Native HEALTHCHECK instruction found in runtime stage. |
| `CIS-4.7` | CIS Docker Benchmark 4.7 / NIST SP 800-190 4.1 | `security-qa/docker/Dockerfile.web-dashboard` | Pinned minimal base image & multi-stage build | **PASS** | INFO | FROM stages=2 (multi-stage=True), usesLatest=False, untagged=False. |
| `CIS-4.9` | CIS Docker Benchmark 4.9 | `security-qa/docker/Dockerfile.web-dashboard` | Use COPY instead of ADD and avoid blanket repo copy | **PASS** | INFO | Uses ADD=False, blanket `COPY .`=False (selective workspace copy enforced=True). |
| `CIS-4.10` | CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3 | `security-qa/docker/Dockerfile.web-dashboard` | No secrets or credentials baked into image | **PASS** | INFO | Zero .env/.git/private-key COPY instructions or hardcoded cloud secrets found. |
| `NIST-4.3-NET` | NIST SP 800-190 4.3 / CIS 5.1 | `security-qa/docker-compose.yml` | Isolated internal Docker network defined for backend services | **PASS** | INFO | Internal isolated networks detected: ['backend-isolated-net'] |
| `CIS-5.13` | CIS Docker Benchmark 5.13 / NIST SP 800-190 4.3 | `security-qa/docker-compose.yml::ai-defense` | Port exposure scoped safely (no wildcard exposure on internal/DB services) | **PASS** | INFO | Service `ai-defense` port bindings=['127.0.0.1:4001:4001'] (internalService=True). |
| `CIS-5.10/5.11` | CIS Docker Benchmark 5.10 & 5.11 | `security-qa/docker-compose.yml::ai-defense` | CPU and Memory resource limits configured | **PASS** | INFO | memoryLimit=True, cpuLimit=True. |
| `CIS-5.12` | CIS Docker Benchmark 5.12 | `security-qa/docker-compose.yml::ai-defense` | Container root filesystem mounted read-only | **PASS** | INFO | read_only=True. |
| `CIS-5.3/5.25` | CIS Docker Benchmark 5.3 & 5.25 | `security-qa/docker-compose.yml::ai-defense` | Linux capabilities dropped (ALL) & no-new-privileges enforced | **PASS** | INFO | cap_drop ALL=True, no-new-privileges=True. |
| `CIS-5.26` | CIS Docker Benchmark 5.26 | `security-qa/docker-compose.yml::ai-defense` | Compose runtime healthcheck configured | **PASS** | INFO | healthcheck=True. |
| `NIST-4.2-SEC` | NIST SP 800-190 4.2.4 | `security-qa/docker-compose.yml::ai-defense` | Secrets must not rely on weak default fallbacks in production | **WARN** | MEDIUM | Service `ai-defense` defines fallback default value for HUB_SECRET_TOKEN or GUARDIAN_PIN via `:-` syntax (acceptable for local hackathon demo, must use Docker/Vault secrets in production). |
| `CIS-5.13` | CIS Docker Benchmark 5.13 / NIST SP 800-190 4.3 | `security-qa/docker-compose.yml::anti-scam` | Port exposure scoped safely (no wildcard exposure on internal/DB services) | **PASS** | INFO | Service `anti-scam` port bindings=['127.0.0.1:4002:4002'] (internalService=True). |
| `CIS-5.10/5.11` | CIS Docker Benchmark 5.10 & 5.11 | `security-qa/docker-compose.yml::anti-scam` | CPU and Memory resource limits configured | **PASS** | INFO | memoryLimit=True, cpuLimit=True. |
| `CIS-5.12` | CIS Docker Benchmark 5.12 | `security-qa/docker-compose.yml::anti-scam` | Container root filesystem mounted read-only | **PASS** | INFO | read_only=True. |
| `CIS-5.3/5.25` | CIS Docker Benchmark 5.3 & 5.25 | `security-qa/docker-compose.yml::anti-scam` | Linux capabilities dropped (ALL) & no-new-privileges enforced | **PASS** | INFO | cap_drop ALL=True, no-new-privileges=True. |
| `CIS-5.26` | CIS Docker Benchmark 5.26 | `security-qa/docker-compose.yml::anti-scam` | Compose runtime healthcheck configured | **PASS** | INFO | healthcheck=True. |
| `NIST-4.2-SEC` | NIST SP 800-190 4.2.4 | `security-qa/docker-compose.yml::anti-scam` | Secrets must not rely on weak default fallbacks in production | **WARN** | MEDIUM | Service `anti-scam` defines fallback default value for HUB_SECRET_TOKEN or GUARDIAN_PIN via `:-` syntax (acceptable for local hackathon demo, must use Docker/Vault secrets in production). |
| `CIS-5.13` | CIS Docker Benchmark 5.13 / NIST SP 800-190 4.3 | `security-qa/docker-compose.yml::web-dashboard` | Port exposure scoped safely (no wildcard exposure on internal/DB services) | **PASS** | INFO | Service `web-dashboard` port bindings=['3000:3000'] (internalService=False). |
| `CIS-5.10/5.11` | CIS Docker Benchmark 5.10 & 5.11 | `security-qa/docker-compose.yml::web-dashboard` | CPU and Memory resource limits configured | **PASS** | INFO | memoryLimit=True, cpuLimit=True. |
| `CIS-5.12` | CIS Docker Benchmark 5.12 | `security-qa/docker-compose.yml::web-dashboard` | Container root filesystem mounted read-only | **PASS** | INFO | read_only=True. |
| `CIS-5.3/5.25` | CIS Docker Benchmark 5.3 & 5.25 | `security-qa/docker-compose.yml::web-dashboard` | Linux capabilities dropped (ALL) & no-new-privileges enforced | **PASS** | INFO | cap_drop ALL=True, no-new-privileges=True. |
| `CIS-5.26` | CIS Docker Benchmark 5.26 | `security-qa/docker-compose.yml::web-dashboard` | Compose runtime healthcheck configured | **PASS** | INFO | healthcheck=True. |
| `CIS-4.10-IGN` | CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3 | `.dockerignore (repo root)` | Root .dockerignore exists and excludes .env, .git, keys & node_modules | **FAIL** | HIGH | Missing `.dockerignore` at repository root! Build context (`context: ..`) sends `.git/`, `.env` (if present locally), and `node_modules/` to Docker daemon. |

## Remediation Guidance (For Tech Lead / M1 — Read-Only Boundary)

- **[MEDIUM] `NIST-4.2-SEC` (security-qa/docker-compose.yml::ai-defense):** Require mandatory env var (`${HUB_SECRET_TOKEN:?required}`) or Docker secrets before production deployment.
- **[MEDIUM] `NIST-4.2-SEC` (security-qa/docker-compose.yml::anti-scam):** Require mandatory env var (`${HUB_SECRET_TOKEN:?required}`) or Docker secrets before production deployment.
- **[HIGH] `CIS-4.10-IGN` (.dockerignore (repo root)):** Tech Lead (M1): Add root `.dockerignore` excluding `.env`, `.env.*`, `.git`, `node_modules`, `*.pem`, `*.key`, `security-qa/reports/`.
