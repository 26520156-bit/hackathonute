# CLOUD ZERO-TRUST IaC SECURITY POLICY AUDIT (CHECKOV / TFSEC STYLE)

- **Generated At:** `2026-12-12T07:30:03.025Z`
- **Policy Catalog:** **38 security rules** (Terraform HCL · Dockerfiles · Docker Compose · Kubernetes YAML)
- **Artifacts Audited:** **10 files**
- **Compliance Score:** **60/60 PASS (100%)** — Failed: **0**

## 1. Summary by Infrastructure Layer

| IaC Layer | Checks Passed | Total Checks | Pass Rate |
| :--- | :---: | :---: | :---: |
| `TERRAFORM` | **18** | 18 | **100.00%** |
| `DOCKERFILE` | **24** | 24 | **100.00%** |
| `DOCKER_COMPOSE` | **7** | 7 | **100.00%** |
| `KUBERNETES` | **11** | 11 | **100.00%** |

## 2. Detailed Policy Verification Matrix

| Rule ID | Layer | Severity | File | Policy Check | Detail | Result |
| :--- | :--- | :---: | :--- | :--- | :--- | :---: |
| `IAC-TF-001` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L68` | Security Group must not allow 0.0.0.0/0 ingress to SSH (22) or RDP (3389) | Zero 0.0.0.0/0 SSH/RDP ingress rules. | **PASS** |
| `IAC-TF-002` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L68` | Security Group must not expose Database (5432/3306/6379) or internal backend ports (4001-4007) to 0.0.0.0/0 | All DB & backend ports isolated from 0.0.0.0/0. | **PASS** |
| `IAC-TF-003` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L22` | AWS KMS Customer-Managed Key must enable automatic annual key rotation | Automatic KMS key rotation enabled. | **PASS** |
| `IAC-TF-004` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L198` | RDS Database must enable storage encryption at rest with KMS | RDS storage encryption enabled with CMK. | **PASS** |
| `IAC-TF-005` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L198` | RDS Database must not be publicly accessible | RDS restricted to private VPC subnet. | **PASS** |
| `IAC-TF-006` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L198` | Production RDS Database must enable Multi-AZ, backup retention >= 7d & deletion protection | RDS Multi-AZ, 35d backup & deletion protection enabled. | **PASS** |
| `IAC-TF-007` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L160` | S3 Audit Bucket must enforce full Public Access Block & KMS Server-Side Encryption | S3 Public Access Block (4/4) & KMS encryption enforced. | **PASS** |
| `IAC-TF-008` | TERRAFORM | **MEDIUM** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L160` | S3 Audit Evidence Bucket must enable object versioning | S3 versioning enabled. | **PASS** |
| `IAC-TF-009` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L47` | Private Subnets must disable automatic public IP assignment | All workload subnets forbid public IPs. | **PASS** |
| `IAC-TF-010` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L147` | ALB Listener & Cloudflare Edge must enforce TLS >= 1.2 (preferably TLS 1.3) | TLS 1.3 / Strict SSL enforced. | **PASS** |
| `IAC-TF-011` | TERRAFORM | **MEDIUM** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L127` | Application Load Balancer must drop invalid HTTP headers & enable access logs | ALB drops invalid headers and logs access to S3. | **PASS** |
| `IAC-TF-012` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L237` | IAM Policies must not grant wildcard `*` Action on wildcard `*` Resource | IAM policies follow least-privilege ARN scoping. | **PASS** |
| `IAC-TF-013` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L218` | CloudWatch Audit Log Groups must enforce >= 365 days retention & KMS encryption | Audit logs encrypted with KMS with 365d retention. | **PASS** |
| `IAC-TF-015` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/aws-zero-trust.tf:L1` | Terraform HCL must contain zero hardcoded API keys, AWS keys, or plaintext passwords | Zero hardcoded secrets in Terraform HCL. | **PASS** |
| `IAC-TF-010` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/cloudflare-waf-edge.tf:L11` | ALB Listener & Cloudflare Edge must enforce TLS >= 1.2 (preferably TLS 1.3) | TLS 1.3 / Strict SSL enforced. | **PASS** |
| `IAC-TF-014` | TERRAFORM | **HIGH** | `security-qa/enterprise-sre-suite/iac-blueprints/cloudflare-waf-edge.tf:L1` | Cloudflare Edge configuration must enforce WAF ruleset, Rate Limiting & HSTS | Cloudflare WAF, Rate Limit & HSTS Preload verified. | **PASS** |
| `IAC-TF-015` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/cloudflare-waf-edge.tf:L1` | Terraform HCL must contain zero hardcoded API keys, AWS keys, or plaintext passwords | Zero hardcoded secrets in Terraform HCL. | **PASS** |
| `IAC-TF-015` | TERRAFORM | **CRITICAL** | `security-qa/enterprise-sre-suite/iac-blueprints/variables.tf:L1` | Terraform HCL must contain zero hardcoded API keys, AWS keys, or plaintext passwords | Zero hardcoded secrets in Terraform HCL. | **PASS** |
| `IAC-DF-001` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.ai-defense:L27` | Dockerfile must drop root privileges with non-root USER instruction | Runs as non-root USER 'node'. | **PASS** |
| `IAC-DF-002` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.ai-defense:L30` | Dockerfile must define a native HEALTHCHECK probe | Native HEALTHCHECK present. | **PASS** |
| `IAC-DF-003` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.ai-defense:L5` | Dockerfile FROM base image must use pinned version tag (no `:latest`) | Pinned base images: node:20-alpine, node:20-alpine. | **PASS** |
| `IAC-DF-004` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.ai-defense:L1` | Dockerfile must use COPY instead of ADD for local files | Uses COPY strictly. | **PASS** |
| `IAC-DF-005` | DOCKERFILE | **CRITICAL** | `security-qa/docker/Dockerfile.ai-defense:L1` | Dockerfile must not bake secrets or .env files into image layers | Zero baked secrets in Dockerfile. | **PASS** |
| `IAC-DF-006` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.ai-defense:L1` | Dockerfile must use multi-stage build or minimal Alpine/Distroless runtime | Minimal Alpine/Distroless runtime verified. | **PASS** |
| `IAC-DF-007` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.ai-defense:L1` | Dockerfile must not install setuid tools or run sudo/chmod 777 | Clean least-privilege filesystem permissions. | **PASS** |
| `IAC-DF-008` | DOCKERFILE | **LOW** | `security-qa/docker/Dockerfile.ai-defense:L17` | Node.js Dockerfile should run with NODE_ENV=production | NODE_ENV=production enforced. | **PASS** |
| `IAC-DF-001` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.anti-scam:L27` | Dockerfile must drop root privileges with non-root USER instruction | Runs as non-root USER 'node'. | **PASS** |
| `IAC-DF-002` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.anti-scam:L30` | Dockerfile must define a native HEALTHCHECK probe | Native HEALTHCHECK present. | **PASS** |
| `IAC-DF-003` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.anti-scam:L5` | Dockerfile FROM base image must use pinned version tag (no `:latest`) | Pinned base images: node:20-alpine, node:20-alpine. | **PASS** |
| `IAC-DF-004` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.anti-scam:L1` | Dockerfile must use COPY instead of ADD for local files | Uses COPY strictly. | **PASS** |
| `IAC-DF-005` | DOCKERFILE | **CRITICAL** | `security-qa/docker/Dockerfile.anti-scam:L1` | Dockerfile must not bake secrets or .env files into image layers | Zero baked secrets in Dockerfile. | **PASS** |
| `IAC-DF-006` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.anti-scam:L1` | Dockerfile must use multi-stage build or minimal Alpine/Distroless runtime | Minimal Alpine/Distroless runtime verified. | **PASS** |
| `IAC-DF-007` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.anti-scam:L1` | Dockerfile must not install setuid tools or run sudo/chmod 777 | Clean least-privilege filesystem permissions. | **PASS** |
| `IAC-DF-008` | DOCKERFILE | **LOW** | `security-qa/docker/Dockerfile.anti-scam:L17` | Node.js Dockerfile should run with NODE_ENV=production | NODE_ENV=production enforced. | **PASS** |
| `IAC-DF-001` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.web-dashboard:L29` | Dockerfile must drop root privileges with non-root USER instruction | Runs as non-root USER 'node'. | **PASS** |
| `IAC-DF-002` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.web-dashboard:L32` | Dockerfile must define a native HEALTHCHECK probe | Native HEALTHCHECK present. | **PASS** |
| `IAC-DF-003` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.web-dashboard:L5` | Dockerfile FROM base image must use pinned version tag (no `:latest`) | Pinned base images: node:20-alpine, node:20-alpine. | **PASS** |
| `IAC-DF-004` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.web-dashboard:L1` | Dockerfile must use COPY instead of ADD for local files | Uses COPY strictly. | **PASS** |
| `IAC-DF-005` | DOCKERFILE | **CRITICAL** | `security-qa/docker/Dockerfile.web-dashboard:L1` | Dockerfile must not bake secrets or .env files into image layers | Zero baked secrets in Dockerfile. | **PASS** |
| `IAC-DF-006` | DOCKERFILE | **MEDIUM** | `security-qa/docker/Dockerfile.web-dashboard:L1` | Dockerfile must use multi-stage build or minimal Alpine/Distroless runtime | Minimal Alpine/Distroless runtime verified. | **PASS** |
| `IAC-DF-007` | DOCKERFILE | **HIGH** | `security-qa/docker/Dockerfile.web-dashboard:L1` | Dockerfile must not install setuid tools or run sudo/chmod 777 | Clean least-privilege filesystem permissions. | **PASS** |
| `IAC-DF-008` | DOCKERFILE | **LOW** | `security-qa/docker/Dockerfile.web-dashboard:L17` | Node.js Dockerfile should run with NODE_ENV=production | NODE_ENV=production enforced. | **PASS** |
| `IAC-DC-001` | DOCKER_COMPOSE | **CRITICAL** | `security-qa/docker-compose.yml:L1` | Compose services must never run with `privileged: true` or `network_mode: host` | No privileged or host-network containers. | **PASS** |
| `IAC-DC-002` | DOCKER_COMPOSE | **HIGH** | `security-qa/docker-compose.yml:L22` | Compose services must mount root filesystem read-only (`read_only: true`) | Read-only root filesystem enforced. | **PASS** |
| `IAC-DC-003` | DOCKER_COMPOSE | **HIGH** | `security-qa/docker-compose.yml:L25` | Compose services must drop ALL Linux capabilities and set `no-new-privileges:true` | cap_drop ALL & no-new-privileges enforced. | **PASS** |
| `IAC-DC-004` | DOCKER_COMPOSE | **HIGH** | `security-qa/docker-compose.yml:L44` | Compose services must set explicit CPU & Memory resource limits | CPU & RAM resource quotas enforced. | **PASS** |
| `IAC-DC-005` | DOCKER_COMPOSE | **HIGH** | `security-qa/docker-compose.yml:L11` | Compose must isolate backend services on an `internal: true` network and avoid 0.0.0.0 port binds | Loopback-only port bindings + internal:true backend network verified. | **PASS** |
| `IAC-DC-006` | DOCKER_COMPOSE | **MEDIUM** | `security-qa/docker-compose.yml:L21` | Compose services must define healthchecks and non-root `user:` | Non-root user & service healthchecks defined. | **PASS** |
| `IAC-DC-007` | DOCKER_COMPOSE | **CRITICAL** | `security-qa/docker-compose.yml:L1` | Compose must never mount `/var/run/docker.sock` into application containers | No Docker socket mounts. | **PASS** |
| `IAC-K8S-001` | KUBERNETES | **HIGH** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L49` | Kubernetes Pod/Container must enforce `runAsNonRoot: true` | runAsNonRoot: true with non-zero UID verified. | **PASS** |
| `IAC-K8S-002` | KUBERNETES | **HIGH** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L49` | Kubernetes Container must enforce `readOnlyRootFilesystem: true` | readOnlyRootFilesystem: true verified. | **PASS** |
| `IAC-K8S-003` | KUBERNETES | **CRITICAL** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L90` | Kubernetes Container must forbid privilege escalation, drop ALL capabilities & never run privileged | No privilege escalation + capabilities drop ALL verified. | **PASS** |
| `IAC-K8S-004` | KUBERNETES | **MEDIUM** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L15` | Kubernetes Pod must enforce `seccompProfile: RuntimeDefault` and `automountServiceAccountToken: false` | Seccomp RuntimeDefault & disabled SA token automount verified. | **PASS** |
| `IAC-K8S-005` | KUBERNETES | **MEDIUM** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L97` | Kubernetes Containers must define CPU & Memory requests/limits and liveness/readiness probes | CPU/Memory quotas and readiness/liveness probes verified. | **PASS** |
| `IAC-K8S-007` | KUBERNETES | **MEDIUM** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L6` | Kubernetes Namespace enforces Restricted PSS & HPA maintains HA minReplicas >= 2 | Restricted Pod Security Standard enforced. | **PASS** |
| `IAC-K8S-008` | KUBERNETES | **CRITICAL** | `services/ai-defense/deploy-prod/k8s/ai-defense-deployment.yaml:L1` | Kubernetes manifests must reference secrets via secretKeyRef (zero hardcoded live secrets) | All sensitive env vars use secretKeyRef. | **PASS** |
| `IAC-K8S-007` | KUBERNETES | **MEDIUM** | `services/ai-defense/deploy-prod/k8s/hpa.yaml:L11` | Kubernetes Namespace enforces Restricted PSS & HPA maintains HA minReplicas >= 2 | HPA HA minReplicas=3. | **PASS** |
| `IAC-K8S-008` | KUBERNETES | **CRITICAL** | `services/ai-defense/deploy-prod/k8s/hpa.yaml:L1` | Kubernetes manifests must reference secrets via secretKeyRef (zero hardcoded live secrets) | All sensitive env vars use secretKeyRef. | **PASS** |
| `IAC-K8S-006` | KUBERNETES | **HIGH** | `services/ai-defense/deploy-prod/k8s/networkpolicy.yaml:L10` | Kubernetes NetworkPolicy must explicitly enforce Ingress + Egress and block Cloud IMDS (169.254.169.254) | Zero-Trust Ingress+Egress NetworkPolicy blocking IMDS verified. | **PASS** |
| `IAC-K8S-008` | KUBERNETES | **CRITICAL** | `services/ai-defense/deploy-prod/k8s/networkpolicy.yaml:L1` | Kubernetes manifests must reference secrets via secretKeyRef (zero hardcoded live secrets) | All sensitive env vars use secretKeyRef. | **PASS** |

## 3. SARIF 2.1.0 Export

- Machine-readable GitHub Code Scanning SARIF: `security-qa/reports/iac-policy-audit.sarif`
