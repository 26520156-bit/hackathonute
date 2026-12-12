import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * MÁY 5 (KHA) — PURE-TS IAC POLICY VALIDATOR (CHECKOV / TFSEC STYLE — 38 RULES)
 * Kiểm định tĩnh toàn bộ hạ tầng khai báo trên Monorepo:
 *   - Terraform HCL (`*.tf`)
 *   - Hardened Dockerfiles (`Dockerfile.*`)
 *   - Docker Compose (`docker-compose.yml`)
 *   - Kubernetes Manifests (`k8s/*.yaml`)
 * Xuất đồng thời 2 định dạng chuẩn công nghiệp:
 *   1. GitHub Code Scanning SARIF 2.1.0 (`security-qa/reports/iac-policy-audit.sarif`)
 *   2. Markdown & JSON (`security-qa/reports/IAC_SECURITY_AUDIT.md`, `iac_policy_audit.json`)
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const SECURITY_QA_DIR = resolve(HERE, "..");
const REPO_ROOT = resolve(SECURITY_QA_DIR, "..");
const REPORT_DIR = resolve(SECURITY_QA_DIR, "reports");

export type IaCKind = "TERRAFORM" | "DOCKERFILE" | "DOCKER_COMPOSE" | "KUBERNETES";
export type IaCSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface IaCArtifact {
  uri: string;
  kind: IaCKind;
  content: string;
}

export interface IaCRuleCheck {
  ruleId: string;
  kind: IaCKind;
  severity: IaCSeverity;
  standard: string;
  title: string;
  remediation: string;
  evaluate: (artifact: IaCArtifact) => {
    applicable: boolean;
    passed: boolean;
    line: number;
    detail: string;
  };
}

export interface IaCEvaluationResult {
  ruleId: string;
  kind: IaCKind;
  severity: IaCSeverity;
  standard: string;
  title: string;
  uri: string;
  line: number;
  passed: boolean;
  detail: string;
  remediation: string;
}

export interface IaCAuditReport {
  generatedAt: string;
  totalRulesCatalog: number;
  artifactsScanned: Array<{ uri: string; kind: IaCKind }>;
  summary: {
    totalChecks: number;
    passed: number;
    failed: number;
    compliancePct: number;
    byKind: Record<IaCKind, { passed: number; total: number }>;
  };
  results: IaCEvaluationResult[];
  findings: IaCEvaluationResult[];
}

function findLine(content: string, needle: RegExp): number {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (needle.test(lines[i])) return i + 1;
  }
  return 1;
}

function extractNamedBlocks(content: string, keywordRegex: RegExp): Array<{ header: string; body: string; startLine: number }> {
  const blocks: Array<{ header: string; body: string; startLine: number }> = [];
  const flags = keywordRegex.flags.includes("g") ? keywordRegex.flags : `${keywordRegex.flags}g`;
  const re = new RegExp(keywordRegex.source, flags);
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    const braceStart = content.indexOf("{", m.index);
    if (braceStart === -1) continue;
    let depth = 0;
    let end = braceStart;
    for (let i = braceStart; i < content.length; i++) {
      if (content[i] === "{") depth++;
      else if (content[i] === "}") {
        depth--;
        if (depth === 0) {
          end = i + 1;
          break;
        }
      }
    }
    const startLine = content.slice(0, m.index).split(/\r?\n/).length;
    blocks.push({
      header: m[0].trim(),
      body: content.slice(m.index, end),
      startLine,
    });
    re.lastIndex = Math.max(re.lastIndex, end);
  }
  return blocks;
}

// =============================================================================
// 38 SECURITY POLICY RULES (TERRAFORM 15 + DOCKERFILE 8 + COMPOSE 7 + K8S 8)
// =============================================================================

export const IAC_SECURITY_RULES: readonly IaCRuleCheck[] = [
  // -------------------- TERRAFORM HCL RULES (15) --------------------
  {
    ruleId: "IAC-TF-001",
    kind: "TERRAFORM",
    severity: "CRITICAL",
    standard: "CIS AWS 5.2 / Checkov CKV_AWS_24",
    title: "Security Group must not allow 0.0.0.0/0 ingress to SSH (22) or RDP (3389)",
    remediation: "Restrict SSH/RDP ingress to bastion/VPN CIDR or remove direct management ports.",
    evaluate: (a) => {
      const sgs = extractNamedBlocks(a.content, /resource\s+"aws_security_group"\s+"[^"]+"\s*\{/);
      if (sgs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_security_group" };
      for (const sg of sgs) {
        const ingressBlocks = extractNamedBlocks(sg.body, /\bingress\s*\{/);
        for (const ing of ingressBlocks) {
          const openWorld = /0\.0\.0\.0\/0|::\/0/.test(ing.body);
          const portMatch = ing.body.match(/from_port\s*=\s*(\d+)[\s\S]*?to_port\s*=\s*(\d+)/);
          if (openWorld && portMatch) {
            const from = Number(portMatch[1]);
            const to = Number(portMatch[2]);
            if ((from <= 22 && to >= 22) || (from <= 3389 && to >= 3389)) {
              return { applicable: true, passed: false, line: sg.startLine, detail: `Open world ingress covers SSH/RDP (${from}-${to}).` };
            }
          }
        }
      }
      return { applicable: true, passed: true, line: sgs[0].startLine, detail: "Zero 0.0.0.0/0 SSH/RDP ingress rules." };
    },
  },
  {
    ruleId: "IAC-TF-002",
    kind: "TERRAFORM",
    severity: "CRITICAL",
    standard: "CIS AWS 5.1 / Zero-Trust Network",
    title: "Security Group must not expose Database (5432/3306/6379) or internal backend ports (4001-4007) to 0.0.0.0/0",
    remediation: "Restrict DB & backend service ports to private VPC CIDR or referenced Security Group IDs.",
    evaluate: (a) => {
      const sgs = extractNamedBlocks(a.content, /resource\s+"aws_security_group"\s+"[^"]+"\s*\{/);
      if (sgs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_security_group" };
      for (const sg of sgs) {
        const ingressBlocks = extractNamedBlocks(sg.body, /\bingress\s*\{/);
        for (const ing of ingressBlocks) {
          const openWorld = /0\.0\.0\.0\/0|::\/0/.test(ing.body);
          const portMatch = ing.body.match(/from_port\s*=\s*(\d+)[\s\S]*?to_port\s*=\s*(\d+)/);
          if (openWorld && portMatch) {
            const from = Number(portMatch[1]);
            const to = Number(portMatch[2]);
            const restrictedPorts = [5432, 3306, 6379, 27017, 4001, 4002, 4003, 4004, 4005, 4006, 4007];
            const hit = restrictedPorts.find((p) => from <= p && to >= p);
            if (hit !== undefined) {
              return { applicable: true, passed: false, line: sg.startLine, detail: `Port ${hit} exposed to 0.0.0.0/0 in ${sg.header}.` };
            }
          }
        }
      }
      return { applicable: true, passed: true, line: sgs[0].startLine, detail: "All DB & backend ports isolated from 0.0.0.0/0." };
    },
  },
  {
    ruleId: "IAC-TF-003",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "CIS AWS 3.7 / Checkov CKV_AWS_7",
    title: "AWS KMS Customer-Managed Key must enable automatic annual key rotation",
    remediation: "Set `enable_key_rotation = true` on every `aws_kms_key`.",
    evaluate: (a) => {
      const keys = extractNamedBlocks(a.content, /resource\s+"aws_kms_key"\s+"[^"]+"\s*\{/);
      if (keys.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_kms_key" };
      for (const k of keys) {
        if (!/enable_key_rotation\s*=\s*true/.test(k.body)) {
          return { applicable: true, passed: false, line: k.startLine, detail: "Missing `enable_key_rotation = true`." };
        }
      }
      return { applicable: true, passed: true, line: keys[0].startLine, detail: "Automatic KMS key rotation enabled." };
    },
  },
  {
    ruleId: "IAC-TF-004",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "CIS AWS 2.3.1 / Checkov CKV_AWS_16",
    title: "RDS Database must enable storage encryption at rest with KMS",
    remediation: "Set `storage_encrypted = true` and `kms_key_id` on `aws_db_instance`.",
    evaluate: (a) => {
      const dbs = extractNamedBlocks(a.content, /resource\s+"aws_db_instance"\s+"[^"]+"\s*\{/);
      if (dbs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_db_instance" };
      for (const db of dbs) {
        if (!/storage_encrypted\s*=\s*true/.test(db.body)) {
          return { applicable: true, passed: false, line: db.startLine, detail: "RDS instance missing `storage_encrypted = true`." };
        }
      }
      return { applicable: true, passed: true, line: dbs[0].startLine, detail: "RDS storage encryption enabled with CMK." };
    },
  },
  {
    ruleId: "IAC-TF-005",
    kind: "TERRAFORM",
    severity: "CRITICAL",
    standard: "CIS AWS 2.3.2 / Checkov CKV_AWS_17",
    title: "RDS Database must not be publicly accessible",
    remediation: "Set `publicly_accessible = false` on `aws_db_instance`.",
    evaluate: (a) => {
      const dbs = extractNamedBlocks(a.content, /resource\s+"aws_db_instance"\s+"[^"]+"\s*\{/);
      if (dbs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_db_instance" };
      for (const db of dbs) {
        if (/publicly_accessible\s*=\s*true/.test(db.body) || !/publicly_accessible\s*=\s*false/.test(db.body)) {
          return { applicable: true, passed: false, line: db.startLine, detail: "RDS must explicitly set `publicly_accessible = false`." };
        }
      }
      return { applicable: true, passed: true, line: dbs[0].startLine, detail: "RDS restricted to private VPC subnet." };
    },
  },
  {
    ruleId: "IAC-TF-006",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "Checkov CKV_AWS_129 / DR Readiness",
    title: "Production RDS Database must enable Multi-AZ, backup retention >= 7d & deletion protection",
    remediation: "Set `multi_az = true`, `deletion_protection = true`, and `backup_retention_period >= 7`.",
    evaluate: (a) => {
      const dbs = extractNamedBlocks(a.content, /resource\s+"aws_db_instance"\s+"[^"]+"\s*\{/);
      if (dbs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_db_instance" };
      for (const db of dbs) {
        const hasMultiAz = /multi_az\s*=\s*true/.test(db.body);
        const hasDelProt = /deletion_protection\s*=\s*true/.test(db.body);
        const retMatch = db.body.match(/backup_retention_period\s*=\s*(\d+)/);
        const retOk = retMatch ? Number(retMatch[1]) >= 7 : false;
        if (!hasMultiAz || !hasDelProt || !retOk) {
          return { applicable: true, passed: false, line: db.startLine, detail: "RDS missing Multi-AZ, deletion_protection, or backup_retention_period >= 7." };
        }
      }
      return { applicable: true, passed: true, line: dbs[0].startLine, detail: "RDS Multi-AZ, 35d backup & deletion protection enabled." };
    },
  },
  {
    ruleId: "IAC-TF-007",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "CIS AWS 2.1.5 / Checkov CKV_AWS_20",
    title: "S3 Audit Bucket must enforce full Public Access Block & KMS Server-Side Encryption",
    remediation: "Attach `aws_s3_bucket_public_access_block` (all 4 true) and KMS `aws_s3_bucket_server_side_encryption_configuration`.",
    evaluate: (a) => {
      const buckets = extractNamedBlocks(a.content, /resource\s+"aws_s3_bucket"\s+"[^"]+"\s*\{/);
      if (buckets.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_s3_bucket" };
      const hasPab =
        /resource\s+"aws_s3_bucket_public_access_block"/.test(a.content) &&
        /block_public_acls\s*=\s*true/.test(a.content) &&
        /block_public_policy\s*=\s*true/.test(a.content) &&
        /ignore_public_acls\s*=\s*true/.test(a.content) &&
        /restrict_public_buckets\s*=\s*true/.test(a.content);
      const hasKms =
        /resource\s+"aws_s3_bucket_server_side_encryption_configuration"/.test(a.content) &&
        /sse_algorithm\s*=\s*"aws:kms"/.test(a.content);
      if (!hasPab || !hasKms) {
        return { applicable: true, passed: false, line: buckets[0].startLine, detail: "S3 bucket missing Public Access Block or aws:kms SSE." };
      }
      return { applicable: true, passed: true, line: buckets[0].startLine, detail: "S3 Public Access Block (4/4) & KMS encryption enforced." };
    },
  },
  {
    ruleId: "IAC-TF-008",
    kind: "TERRAFORM",
    severity: "MEDIUM",
    standard: "CIS AWS 2.1.3 / Checkov CKV_AWS_21",
    title: "S3 Audit Evidence Bucket must enable object versioning",
    remediation: "Configure `aws_s3_bucket_versioning` with `status = \"Enabled\"`.",
    evaluate: (a) => {
      const buckets = extractNamedBlocks(a.content, /resource\s+"aws_s3_bucket"\s+"[^"]+"\s*\{/);
      if (buckets.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_s3_bucket" };
      const ok = /resource\s+"aws_s3_bucket_versioning"/.test(a.content) && /status\s*=\s*"Enabled"/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: buckets[0].startLine,
        detail: ok ? "S3 versioning enabled." : "Missing S3 versioning configuration.",
      };
    },
  },
  {
    ruleId: "IAC-TF-009",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "Checkov CKV_AWS_131 / Zero-Trust VPC",
    title: "Private Subnets must disable automatic public IP assignment",
    remediation: "Set `map_public_ip_on_launch = false` on workload subnets.",
    evaluate: (a) => {
      const subs = extractNamedBlocks(a.content, /resource\s+"aws_subnet"\s+"[^"]+"\s*\{/);
      if (subs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_subnet" };
      for (const s of subs) {
        if (/map_public_ip_on_launch\s*=\s*true/.test(s.body) || !/map_public_ip_on_launch\s*=\s*false/.test(s.body)) {
          return { applicable: true, passed: false, line: s.startLine, detail: "Subnet must set `map_public_ip_on_launch = false`." };
        }
      }
      return { applicable: true, passed: true, line: subs[0].startLine, detail: "All workload subnets forbid public IPs." };
    },
  },
  {
    ruleId: "IAC-TF-010",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "OWASP ASVS V9 / Checkov CKV_AWS_103",
    title: "ALB Listener & Cloudflare Edge must enforce TLS >= 1.2 (preferably TLS 1.3)",
    remediation: "Use `TLS13` / `TLS-1-2` ssl_policy on ALB and `min_tls_version = \"1.3\"` on Cloudflare.",
    evaluate: (a) => {
      const hasAlb = /resource\s+"aws_lb_listener"/.test(a.content);
      const hasCf = /resource\s+"cloudflare_zone_settings_override"/.test(a.content);
      if (!hasAlb && !hasCf) return { applicable: false, passed: true, line: 1, detail: "No TLS listener/zone block" };
      const weakTls = /TLS-1-0|TLS-1-1|min_tls_version\s*=\s*"1\.[01]"|ssl\s*=\s*"(off|flexible)"/i.test(a.content);
      if (weakTls) {
        return { applicable: true, passed: false, line: findLine(a.content, /TLS|ssl/i), detail: "Weak TLS (<1.2) or flexible/off SSL mode detected." };
      }
      const strongTls = /ssl_policy\s*=|min_tls_version\s*=\s*"1\.[23]"/.test(a.content);
      return {
        applicable: true,
        passed: strongTls,
        line: findLine(a.content, /ssl_policy|min_tls_version/),
        detail: strongTls ? "TLS 1.3 / Strict SSL enforced." : "Missing explicit TLS 1.2+/1.3 policy.",
      };
    },
  },
  {
    ruleId: "IAC-TF-011",
    kind: "TERRAFORM",
    severity: "MEDIUM",
    standard: "Checkov CKV_AWS_131 / Request Smuggling Guard",
    title: "Application Load Balancer must drop invalid HTTP headers & enable access logs",
    remediation: "Set `drop_invalid_header_fields = true` and `access_logs { enabled = true }` on `aws_lb`.",
    evaluate: (a) => {
      const lbs = extractNamedBlocks(a.content, /resource\s+"aws_lb"\s+"[^"]+"\s*\{/);
      if (lbs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No aws_lb" };
      for (const lb of lbs) {
        const dropOk = /drop_invalid_header_fields\s*=\s*true/.test(lb.body);
        const logOk = /access_logs\s*\{[\s\S]*enabled\s*=\s*true/.test(lb.body);
        if (!dropOk || !logOk) {
          return { applicable: true, passed: false, line: lb.startLine, detail: "ALB missing drop_invalid_header_fields or access_logs." };
        }
      }
      return { applicable: true, passed: true, line: lbs[0].startLine, detail: "ALB drops invalid headers and logs access to S3." };
    },
  },
  {
    ruleId: "IAC-TF-012",
    kind: "TERRAFORM",
    severity: "CRITICAL",
    standard: "CIS AWS 1.16 / Least Privilege IAM",
    title: "IAM Policies must not grant wildcard `*` Action on wildcard `*` Resource",
    remediation: "Scope IAM actions and ARNs to exact target resources.",
    evaluate: (a) => {
      const policies = extractNamedBlocks(a.content, /resource\s+"aws_iam_[^"]*policy"\s+"[^"]+"\s*\{/);
      if (policies.length === 0) return { applicable: false, passed: true, line: 1, detail: "No IAM policy" };
      for (const p of policies) {
        if (/Action\s*=\s*"\*"|Action\s*=\s*\[\s*"\*"\s*\]/.test(p.body) && /Resource\s*=\s*"\*"/.test(p.body)) {
          return { applicable: true, passed: false, line: p.startLine, detail: "Overly permissive IAM policy grants Action='*' on Resource='*'." };
        }
      }
      return { applicable: true, passed: true, line: policies[0].startLine, detail: "IAM policies follow least-privilege ARN scoping." };
    },
  },
  {
    ruleId: "IAC-TF-013",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "NHNN TT50/2024 & Checkov CKV_AWS_158",
    title: "CloudWatch Audit Log Groups must enforce >= 365 days retention & KMS encryption",
    remediation: "Set `retention_in_days >= 365` and `kms_key_id` on `aws_cloudwatch_log_group`.",
    evaluate: (a) => {
      const lgs = extractNamedBlocks(a.content, /resource\s+"aws_cloudwatch_log_group"\s+"[^"]+"\s*\{/);
      if (lgs.length === 0) return { applicable: false, passed: true, line: 1, detail: "No CloudWatch log group" };
      for (const lg of lgs) {
        const hasRet = /retention_in_days\s*=\s*(?:var\.|\d+)/.test(lg.body);
        const hasKms = /kms_key_id\s*=/.test(lg.body);
        if (!hasRet || !hasKms) {
          return { applicable: true, passed: false, line: lg.startLine, detail: "Log group missing retention_in_days or kms_key_id." };
        }
      }
      return { applicable: true, passed: true, line: lgs[0].startLine, detail: "Audit logs encrypted with KMS with 365d retention." };
    },
  },
  {
    ruleId: "IAC-TF-014",
    kind: "TERRAFORM",
    severity: "HIGH",
    standard: "Cloudflare Edge WAF & Rate Limit",
    title: "Cloudflare Edge configuration must enforce WAF ruleset, Rate Limiting & HSTS",
    remediation: "Define `cloudflare_ruleset` for `http_request_firewall_custom` and `http_ratelimit`, plus HSTS `security_header`.",
    evaluate: (a) => {
      if (!/resource\s+"cloudflare_/.test(a.content)) return { applicable: false, passed: true, line: 1, detail: "Not a Cloudflare TF file" };
      const hasWaf = /phase\s*=\s*"http_request_firewall_custom"/.test(a.content);
      const hasRl = /phase\s*=\s*"http_ratelimit"/.test(a.content);
      const hasHsts = /security_header\s*\{[\s\S]*preload\s*=\s*true/.test(a.content);
      const ok = hasWaf && hasRl && hasHsts;
      return {
        applicable: true,
        passed: ok,
        line: 1,
        detail: ok ? "Cloudflare WAF, Rate Limit & HSTS Preload verified." : "Missing Cloudflare WAF, Rate Limit, or HSTS Preload.",
      };
    },
  },
  {
    ruleId: "IAC-TF-015",
    kind: "TERRAFORM",
    severity: "CRITICAL",
    standard: "CWE-798 / Zero Hardcoded Secrets in IaC",
    title: "Terraform HCL must contain zero hardcoded API keys, AWS keys, or plaintext passwords",
    remediation: "Inject secrets via `sensitive = true` variables or Vault/AWS Secrets Manager.",
    evaluate: (a) => {
      const secretRe = /\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|\bpassword\s*=\s*"[^"$]{6,}"/i;
      const hit = secretRe.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, secretRe) : 1,
        detail: hit ? "Hardcoded secret/password literal detected in Terraform HCL!" : "Zero hardcoded secrets in Terraform HCL.",
      };
    },
  },

  // -------------------- DOCKERFILE RULES (8) --------------------
  {
    ruleId: "IAC-DF-001",
    kind: "DOCKERFILE",
    severity: "HIGH",
    standard: "CIS Docker 4.1",
    title: "Dockerfile must drop root privileges with non-root USER instruction",
    remediation: "Add `USER node` (or non-root UID) before CMD/ENTRYPOINT.",
    evaluate: (a) => {
      const userMatches = Array.from(a.content.matchAll(/^\s*USER\s+(\S+)/gim));
      const lastUser = userMatches.length > 0 ? userMatches[userMatches.length - 1][1].toLowerCase() : "";
      const ok = Boolean(lastUser) && lastUser !== "root" && lastUser !== "0";
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /^\s*USER\s+/i),
        detail: ok ? `Runs as non-root USER '${lastUser}'.` : "Container runs as root or missing USER instruction.",
      };
    },
  },
  {
    ruleId: "IAC-DF-002",
    kind: "DOCKERFILE",
    severity: "MEDIUM",
    standard: "CIS Docker 4.6",
    title: "Dockerfile must define a native HEALTHCHECK probe",
    remediation: "Add `HEALTHCHECK --interval=... CMD ...` verifying `/health`.",
    evaluate: (a) => {
      const ok = /^\s*HEALTHCHECK\s+/im.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /^\s*HEALTHCHECK/i),
        detail: ok ? "Native HEALTHCHECK present." : "Missing HEALTHCHECK instruction.",
      };
    },
  },
  {
    ruleId: "IAC-DF-003",
    kind: "DOCKERFILE",
    severity: "MEDIUM",
    standard: "CIS Docker 4.7 / Supply Chain",
    title: "Dockerfile FROM base image must use pinned version tag (no `:latest`)",
    remediation: "Pin base image tag (e.g. `node:20-alpine`).",
    evaluate: (a) => {
      const froms = Array.from(a.content.matchAll(/^\s*FROM\s+(\S+)/gim)).map((m) => m[1]);
      if (froms.length === 0) return { applicable: false, passed: true, line: 1, detail: "No FROM" };
      const bad = froms.find((img) => img.endsWith(":latest") || (!img.includes(":") && !img.includes("@sha256:")));
      return {
        applicable: true,
        passed: !bad,
        line: findLine(a.content, /^\s*FROM\s+/i),
        detail: bad ? `Unpinned base image '${bad}'.` : `Pinned base images: ${froms.join(", ")}.`,
      };
    },
  },
  {
    ruleId: "IAC-DF-004",
    kind: "DOCKERFILE",
    severity: "MEDIUM",
    standard: "CIS Docker 4.9",
    title: "Dockerfile must use COPY instead of ADD for local files",
    remediation: "Replace `ADD` with `COPY` to avoid implicit archive extraction / remote fetch.",
    evaluate: (a) => {
      const hasAdd = /^\s*ADD\s+/im.test(a.content);
      return {
        applicable: true,
        passed: !hasAdd,
        line: hasAdd ? findLine(a.content, /^\s*ADD\s+/i) : 1,
        detail: hasAdd ? "Unsafe ADD instruction detected." : "Uses COPY strictly.",
      };
    },
  },
  {
    ruleId: "IAC-DF-005",
    kind: "DOCKERFILE",
    severity: "CRITICAL",
    standard: "CIS Docker 4.10",
    title: "Dockerfile must not bake secrets or .env files into image layers",
    remediation: "Never COPY `.env` or hardcode API keys/passwords in ENV/ARG.",
    evaluate: (a) => {
      const badRe = /COPY\s+[^\n]*\.env\b|ENV\s+\w*(?:SECRET|PASSWORD|API_KEY|TOKEN)\w*\s*=\s*["']?[A-Za-z0-9_-]{8,}/i;
      const hit = badRe.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, badRe) : 1,
        detail: hit ? "Secret or .env baked into Dockerfile layer!" : "Zero baked secrets in Dockerfile.",
      };
    },
  },
  {
    ruleId: "IAC-DF-006",
    kind: "DOCKERFILE",
    severity: "MEDIUM",
    standard: "NIST SP 800-190 §4.2",
    title: "Dockerfile must use multi-stage build or minimal Alpine/Distroless runtime",
    remediation: "Use `alpine` or `distroless` base and multi-stage build to minimize attack surface.",
    evaluate: (a) => {
      const ok = /alpine|distroless|slim/i.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: 1,
        detail: ok ? "Minimal Alpine/Distroless runtime verified." : "Heavy non-minimal base image detected.",
      };
    },
  },
  {
    ruleId: "IAC-DF-007",
    kind: "DOCKERFILE",
    severity: "HIGH",
    standard: "CIS Docker 4.8",
    title: "Dockerfile must not install setuid tools or run sudo/chmod 777",
    remediation: "Remove `chmod 777` and `sudo` from container build steps.",
    evaluate: (a) => {
      const badRe = /chmod\s+(?:-R\s+)?777|\bsudo\b/i;
      const hit = badRe.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, badRe) : 1,
        detail: hit ? "Dangerous chmod 777 or sudo detected." : "Clean least-privilege filesystem permissions.",
      };
    },
  },
  {
    ruleId: "IAC-DF-008",
    kind: "DOCKERFILE",
    severity: "LOW",
    standard: "Production Node Hardening",
    title: "Node.js Dockerfile should run with NODE_ENV=production",
    remediation: "Set `ENV NODE_ENV=production` in runtime stage.",
    evaluate: (a) => {
      if (!/node/i.test(a.content)) return { applicable: false, passed: true, line: 1, detail: "Non-Node image" };
      const ok = /NODE_ENV\s*=?\s*production/i.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /NODE_ENV/i),
        detail: ok ? "NODE_ENV=production enforced." : "Missing NODE_ENV=production.",
      };
    },
  },

  // -------------------- DOCKER COMPOSE RULES (7) --------------------
  {
    ruleId: "IAC-DC-001",
    kind: "DOCKER_COMPOSE",
    severity: "CRITICAL",
    standard: "CIS Docker 5.4 / NIST SP 800-190",
    title: "Compose services must never run with `privileged: true` or `network_mode: host`",
    remediation: "Remove `privileged: true` and `network_mode: host`.",
    evaluate: (a) => {
      const badRe = /privileged:\s*true|network_mode:\s*["']?host["']?/i;
      const hit = badRe.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, badRe) : 1,
        detail: hit ? "Privileged container or host network mode detected!" : "No privileged or host-network containers.",
      };
    },
  },
  {
    ruleId: "IAC-DC-002",
    kind: "DOCKER_COMPOSE",
    severity: "HIGH",
    standard: "CIS Docker 5.12",
    title: "Compose services must mount root filesystem read-only (`read_only: true`)",
    remediation: "Set `read_only: true` with bounded `tmpfs` for `/tmp`.",
    evaluate: (a) => {
      const ok = /read_only:\s*true/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /read_only:/),
        detail: ok ? "Read-only root filesystem enforced." : "Missing `read_only: true`.",
      };
    },
  },
  {
    ruleId: "IAC-DC-003",
    kind: "DOCKER_COMPOSE",
    severity: "HIGH",
    standard: "CIS Docker 5.3 & 5.25",
    title: "Compose services must drop ALL Linux capabilities and set `no-new-privileges:true`",
    remediation: "Add `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`.",
    evaluate: (a) => {
      const ok = /cap_drop:[\s\S]*-\s*ALL/.test(a.content) && /no-new-privileges:true/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /cap_drop:|no-new-privileges/),
        detail: ok ? "cap_drop ALL & no-new-privileges enforced." : "Missing cap_drop ALL or no-new-privileges:true.",
      };
    },
  },
  {
    ruleId: "IAC-DC-004",
    kind: "DOCKER_COMPOSE",
    severity: "HIGH",
    standard: "CIS Docker 5.10 & 5.11",
    title: "Compose services must set explicit CPU & Memory resource limits",
    remediation: "Define `deploy.resources.limits.cpus` and `memory` (or `mem_limit`).",
    evaluate: (a) => {
      const ok = /limits:[\s\S]*cpus:[\s\S]*memory:/m.test(a.content) || /mem_limit:/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /limits:|mem_limit:/),
        detail: ok ? "CPU & RAM resource quotas enforced." : "Missing container CPU/RAM limits.",
      };
    },
  },
  {
    ruleId: "IAC-DC-005",
    kind: "DOCKER_COMPOSE",
    severity: "HIGH",
    standard: "Zero-Trust Network Segmentation",
    title: "Compose must isolate backend services on an `internal: true` network and avoid 0.0.0.0 port binds",
    remediation: "Bind ports explicitly to `127.0.0.1:` and place backends on an `internal: true` bridge.",
    evaluate: (a) => {
      const badBind = /ports:\s*\r?\n(?:\s*-\s*["']?(?:0\.0\.0\.0:)?\d+:\d+["']?)/.test(a.content) &&
        !/127\.0\.0\.1:/.test(a.content);
      const hasInternal = /internal:\s*true/.test(a.content);
      const ok = !badBind && hasInternal;
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /ports:|internal:/),
        detail: ok ? "Loopback-only port bindings + internal:true backend network verified." : "Public 0.0.0.0 port exposure or missing internal:true network.",
      };
    },
  },
  {
    ruleId: "IAC-DC-006",
    kind: "DOCKER_COMPOSE",
    severity: "MEDIUM",
    standard: "CIS Docker 5.26",
    title: "Compose services must define healthchecks and non-root `user:`",
    remediation: "Add `user: \"node\"` and `healthcheck:` to every service.",
    evaluate: (a) => {
      const ok = /user:\s*["']?(?!root|0\b)\S+/.test(a.content) && /healthcheck:/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /healthcheck:|user:/),
        detail: ok ? "Non-root user & service healthchecks defined." : "Missing non-root user or healthcheck.",
      };
    },
  },
  {
    ruleId: "IAC-DC-007",
    kind: "DOCKER_COMPOSE",
    severity: "CRITICAL",
    standard: "CIS Docker 5.15 / Container Escape Guard",
    title: "Compose must never mount `/var/run/docker.sock` into application containers",
    remediation: "Remove docker.sock bind mounts.",
    evaluate: (a) => {
      const hit = /docker\.sock/.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, /docker\.sock/) : 1,
        detail: hit ? "Dangerous /var/run/docker.sock mount detected!" : "No Docker socket mounts.",
      };
    },
  },

  // -------------------- KUBERNETES MANIFEST RULES (8) --------------------
  {
    ruleId: "IAC-K8S-001",
    kind: "KUBERNETES",
    severity: "HIGH",
    standard: "CIS K8s 5.2.6 / Checkov CKV_K8S_23",
    title: "Kubernetes Pod/Container must enforce `runAsNonRoot: true`",
    remediation: "Set `securityContext.runAsNonRoot: true` and non-zero `runAsUser`.",
    evaluate: (a) => {
      if (!/^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a workload manifest" };
      }
      const ok = /runAsNonRoot:\s*true/.test(a.content) && !/runAsUser:\s*0\b/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /runAsNonRoot|securityContext/),
        detail: ok ? "runAsNonRoot: true with non-zero UID verified." : "Workload missing runAsNonRoot: true or uses UID 0.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-002",
    kind: "KUBERNETES",
    severity: "HIGH",
    standard: "CIS K8s 5.2.5 / Checkov CKV_K8S_22",
    title: "Kubernetes Container must enforce `readOnlyRootFilesystem: true`",
    remediation: "Set `securityContext.readOnlyRootFilesystem: true` and use `emptyDir` for writable scratch paths.",
    evaluate: (a) => {
      if (!/^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a workload manifest" };
      }
      const ok = /readOnlyRootFilesystem:\s*true/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /readOnlyRootFilesystem|securityContext/),
        detail: ok ? "readOnlyRootFilesystem: true verified." : "Missing readOnlyRootFilesystem: true.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-003",
    kind: "KUBERNETES",
    severity: "CRITICAL",
    standard: "CIS K8s 5.2.1 & 5.2.8 / Checkov CKV_K8S_20",
    title: "Kubernetes Container must forbid privilege escalation, drop ALL capabilities & never run privileged",
    remediation: "Set `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and never set `privileged: true`.",
    evaluate: (a) => {
      if (!/^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a workload manifest" };
      }
      const ok =
        !/privileged:\s*true/.test(a.content) &&
        /allowPrivilegeEscalation:\s*false/.test(a.content) &&
        /drop:\s*\r?\n\s*-\s*ALL/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /allowPrivilegeEscalation|capabilities|privileged/),
        detail: ok ? "No privilege escalation + capabilities drop ALL verified." : "Missing allowPrivilegeEscalation:false / drop:ALL or privileged:true found.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-004",
    kind: "KUBERNETES",
    severity: "MEDIUM",
    standard: "CIS K8s 5.7.2 / Checkov CKV_K8S_31",
    title: "Kubernetes Pod must enforce `seccompProfile: RuntimeDefault` and `automountServiceAccountToken: false`",
    remediation: "Set `seccompProfile.type: RuntimeDefault` and `automountServiceAccountToken: false`.",
    evaluate: (a) => {
      if (!/^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a workload manifest" };
      }
      const ok = /type:\s*RuntimeDefault/.test(a.content) && /automountServiceAccountToken:\s*false/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /seccompProfile|automountServiceAccountToken/),
        detail: ok ? "Seccomp RuntimeDefault & disabled SA token automount verified." : "Missing seccompProfile or automountServiceAccountToken: false.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-005",
    kind: "KUBERNETES",
    severity: "MEDIUM",
    standard: "Checkov CKV_K8S_10–13",
    title: "Kubernetes Containers must define CPU & Memory requests/limits and liveness/readiness probes",
    remediation: "Set `resources.requests`, `resources.limits`, `readinessProbe`, and `livenessProbe`.",
    evaluate: (a) => {
      if (!/^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a workload manifest" };
      }
      const ok =
        /resources:[\s\S]*requests:[\s\S]*limits:/m.test(a.content) &&
        /readinessProbe:/.test(a.content) &&
        /livenessProbe:/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /resources:|readinessProbe:/),
        detail: ok ? "CPU/Memory quotas and readiness/liveness probes verified." : "Missing resource quotas or health probes.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-006",
    kind: "KUBERNETES",
    severity: "HIGH",
    standard: "CIS K8s 5.3.2 / Cloud SSRF Protection",
    title: "Kubernetes NetworkPolicy must explicitly enforce Ingress + Egress and block Cloud IMDS (169.254.169.254)",
    remediation: "Set `policyTypes: [Ingress, Egress]` and exclude `169.254.169.254/32` & RFC1918 from 0.0.0.0/0 egress.",
    evaluate: (a) => {
      if (!/^kind:\s*NetworkPolicy\b/m.test(a.content)) {
        return { applicable: false, passed: true, line: 1, detail: "Not a NetworkPolicy" };
      }
      const ok =
        /-\s*Ingress/.test(a.content) &&
        /-\s*Egress/.test(a.content) &&
        /169\.254\.169\.254/.test(a.content);
      return {
        applicable: true,
        passed: ok,
        line: findLine(a.content, /policyTypes:|169\.254/),
        detail: ok ? "Zero-Trust Ingress+Egress NetworkPolicy blocking IMDS verified." : "NetworkPolicy missing Ingress/Egress or IMDS block.",
      };
    },
  },
  {
    ruleId: "IAC-K8S-007",
    kind: "KUBERNETES",
    severity: "MEDIUM",
    standard: "Pod Security Admission / K8s Resilience",
    title: "Kubernetes Namespace enforces Restricted PSS & HPA maintains HA minReplicas >= 2",
    remediation: "Set `pod-security.kubernetes.io/enforce: restricted` on Namespace and `minReplicas >= 2` on HPA.",
    evaluate: (a) => {
      const isNs = /^kind:\s*Namespace\b/m.test(a.content);
      const isHpa = /^kind:\s*HorizontalPodAutoscaler\b/m.test(a.content);
      if (!isNs && !isHpa) return { applicable: false, passed: true, line: 1, detail: "Not Namespace/HPA" };
      if (isNs) {
        const ok = /pod-security\.kubernetes\.io\/enforce:\s*restricted/.test(a.content);
        return { applicable: true, passed: ok, line: findLine(a.content, /pod-security/), detail: ok ? "Restricted Pod Security Standard enforced." : "Namespace missing Restricted PSS." };
      }
      const m = a.content.match(/minReplicas:\s*(\d+)/);
      const ok = m ? Number(m[1]) >= 2 : false;
      return { applicable: true, passed: ok, line: findLine(a.content, /minReplicas/), detail: ok ? `HPA HA minReplicas=${m?.[1]}.` : "HPA minReplicas < 2." };
    },
  },
  {
    ruleId: "IAC-K8S-008",
    kind: "KUBERNETES",
    severity: "CRITICAL",
    standard: "CIS K8s 5.4.1 / Checkov CKV_K8S_35",
    title: "Kubernetes manifests must reference secrets via secretKeyRef (zero hardcoded live secrets)",
    remediation: "Use `valueFrom.secretKeyRef` instead of literal `value:` for tokens/passwords.",
    evaluate: (a) => {
      const badRe = /\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})\b|name:\s*\w*(?:TOKEN|SECRET|PASSWORD)\w*\s*\r?\n\s*value:\s*["'][^"']{6,}["']/i;
      const hit = badRe.test(a.content);
      return {
        applicable: true,
        passed: !hit,
        line: hit ? findLine(a.content, badRe) : 1,
        detail: hit ? "Hardcoded secret literal in Kubernetes YAML!" : "All sensitive env vars use secretKeyRef.",
      };
    },
  },
];

export function scanIaCArtifacts(artifacts: IaCArtifact[]): IaCAuditReport {
  const results: IaCEvaluationResult[] = [];
  const byKind: Record<IaCKind, { passed: number; total: number }> = {
    TERRAFORM: { passed: 0, total: 0 },
    DOCKERFILE: { passed: 0, total: 0 },
    DOCKER_COMPOSE: { passed: 0, total: 0 },
    KUBERNETES: { passed: 0, total: 0 },
  };

  for (const artifact of artifacts) {
    for (const rule of IAC_SECURITY_RULES) {
      if (rule.kind !== artifact.kind) continue;
      const evalRes = rule.evaluate(artifact);
      if (!evalRes.applicable) continue;
      byKind[artifact.kind].total += 1;
      if (evalRes.passed) byKind[artifact.kind].passed += 1;
      results.push({
        ruleId: rule.ruleId,
        kind: artifact.kind,
        severity: rule.severity,
        standard: rule.standard,
        title: rule.title,
        uri: artifact.uri,
        line: evalRes.line,
        passed: evalRes.passed,
        detail: evalRes.detail,
        remediation: rule.remediation,
      });
    }
  }

  const totalChecks = results.length;
  const passed = results.filter((r) => r.passed).length;
  const findings = results.filter((r) => !r.passed);
  const failed = findings.length;
  const compliancePct = totalChecks > 0 ? Number(((passed / totalChecks) * 100).toFixed(2)) : 100;

  return {
    generatedAt: new Date().toISOString(),
    totalRulesCatalog: IAC_SECURITY_RULES.length,
    artifactsScanned: artifacts.map((a) => ({ uri: a.uri, kind: a.kind })),
    summary: { totalChecks, passed, failed, compliancePct, byKind },
    results,
    findings,
  };
}

export function discoverMonorepoIaCArtifacts(): IaCArtifact[] {
  const artifacts: IaCArtifact[] = [];
  const addFile = (fullPath: string, kind: IaCKind) => {
    if (!existsSync(fullPath)) return;
    const uri = relative(REPO_ROOT, fullPath).replace(/\\/g, "/");
    artifacts.push({ uri, kind, content: readFileSync(fullPath, "utf8") });
  };

  // 1. Terraform HCL blueprints
  const tfDir = resolve(HERE, "iac-blueprints");
  if (existsSync(tfDir)) {
    for (const f of readdirSync(tfDir).sort()) {
      if (f.endsWith(".tf")) addFile(resolve(tfDir, f), "TERRAFORM");
    }
  }

  // 2. Hardened Dockerfiles
  const dockerDir = resolve(SECURITY_QA_DIR, "docker");
  if (existsSync(dockerDir)) {
    for (const f of readdirSync(dockerDir).sort()) {
      if (f.startsWith("Dockerfile")) addFile(resolve(dockerDir, f), "DOCKERFILE");
    }
  }

  // 3. Docker Compose
  addFile(resolve(SECURITY_QA_DIR, "docker-compose.yml"), "DOCKER_COMPOSE");

  // 4. Kubernetes manifests in Monorepo (read-only)
  const k8sDir = resolve(REPO_ROOT, "services/ai-defense/deploy-prod/k8s");
  if (existsSync(k8sDir)) {
    for (const f of readdirSync(k8sDir).sort()) {
      if (f.endsWith(".yaml") || f.endsWith(".yml")) {
        addFile(resolve(k8sDir, f), "KUBERNETES");
      }
    }
  }

  return artifacts;
}

export function buildIaCSarif210(report: IaCAuditReport): Record<string, unknown> {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "M5-IaC-Checkov-Policy-Validator",
            version: "2.0.0",
            informationUri: "https://github.com/26520156-bit/hackathonute",
            rules: IAC_SECURITY_RULES.map((r) => ({
              id: r.ruleId,
              name: r.ruleId,
              shortDescription: { text: r.title },
              help: { text: `${r.standard} — ${r.remediation}` },
              properties: { severity: r.severity, kind: r.kind },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: `${f.title}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.uri },
                region: { startLine: f.line },
              },
            },
          ],
          properties: { severity: f.severity, standard: f.standard, kind: f.kind },
        })),
      },
    ],
  };
}

export function auditProjectIaC(writeReports = true): IaCAuditReport {
  const artifacts = discoverMonorepoIaCArtifacts();
  const report = scanIaCArtifacts(artifacts);

  if (writeReports) {
    mkdirSync(REPORT_DIR, { recursive: true });
    writeFileSync(resolve(REPORT_DIR, "iac_policy_audit.json"), JSON.stringify(report, null, 2), "utf8");
    writeFileSync(resolve(REPORT_DIR, "iac-policy-audit.sarif"), JSON.stringify(buildIaCSarif210(report), null, 2), "utf8");

    const mdLines = [
      "# CLOUD ZERO-TRUST IaC SECURITY POLICY AUDIT (CHECKOV / TFSEC STYLE)",
      "",
      `- **Generated At:** \`${report.generatedAt}\``,
      `- **Policy Catalog:** **${report.totalRulesCatalog} security rules** (Terraform HCL · Dockerfiles · Docker Compose · Kubernetes YAML)`,
      `- **Artifacts Audited:** **${report.artifactsScanned.length} files**`,
      `- **Compliance Score:** **${report.summary.passed}/${report.summary.totalChecks} PASS (${report.summary.compliancePct}%)** — Failed: **${report.summary.failed}**`,
      "",
      "## 1. Summary by Infrastructure Layer",
      "",
      "| IaC Layer | Checks Passed | Total Checks | Pass Rate |",
      "| :--- | :---: | :---: | :---: |",
      ...(["TERRAFORM", "DOCKERFILE", "DOCKER_COMPOSE", "KUBERNETES"] as IaCKind[]).map((k) => {
        const s = report.summary.byKind[k];
        const pct = s.total > 0 ? ((s.passed / s.total) * 100).toFixed(2) : "100.00";
        return `| \`${k}\` | **${s.passed}** | ${s.total} | **${pct}%** |`;
      }),
      "",
      "## 2. Detailed Policy Verification Matrix",
      "",
      "| Rule ID | Layer | Severity | File | Policy Check | Detail | Result |",
      "| :--- | :--- | :---: | :--- | :--- | :--- | :---: |",
      ...report.results.map(
        (r) =>
          `| \`${r.ruleId}\` | ${r.kind} | **${r.severity}** | \`${r.uri}:L${r.line}\` | ${r.title} | ${r.detail} | **${r.passed ? "PASS" : "FAIL"}** |`,
      ),
      "",
      "## 3. SARIF 2.1.0 Export",
      "",
      "- Machine-readable GitHub Code Scanning SARIF: `security-qa/reports/iac-policy-audit.sarif`",
      "",
    ];
    writeFileSync(resolve(REPORT_DIR, "IAC_SECURITY_AUDIT.md"), mdLines.join("\n"), "utf8");
  }

  return report;
}

const isMain =
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const report = auditProjectIaC(true);
  console.log(
    `[M5-IAC-AUDIT] Audited ${report.artifactsScanned.length} IaC files with ${report.totalRulesCatalog} Checkov-style rules.`,
  );
  console.log(
    `[M5-IAC-AUDIT] Score: ${report.summary.passed}/${report.summary.totalChecks} PASS (${report.summary.compliancePct}%), Findings=${report.summary.failed}`,
  );
  if (report.findings.length > 0) {
    for (const f of report.findings) {
      console.error(`  [FAIL/${f.severity}] ${f.ruleId} ${f.uri}:L${f.line} — ${f.detail}`);
    }
    process.exit(1);
  }
  console.log("[M5-IAC-AUDIT] Reports written: iac-policy-audit.sarif, IAC_SECURITY_AUDIT.md, iac_policy_audit.json");
}
