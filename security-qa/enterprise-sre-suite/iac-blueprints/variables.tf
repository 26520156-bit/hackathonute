# =============================================================================
# AI DEFENSE & ANTI-SCAM 2026 — TERRAFORM ZERO-TRUST VARIABLES
# Managed by M5 (Kha) inside security-qa/enterprise-sre-suite/iac-blueprints/
# =============================================================================

variable "project_name" {
  description = "Platform identifier used for Zero-Trust resource tagging."
  type        = string
  default     = "ai-defense-antiscam-2026"
}

variable "environment" {
  description = "Deployment environment (staging | production)."
  type        = string
  default     = "production"
}

variable "aws_region" {
  description = "Primary AWS region closest to Vietnam financial networks."
  type        = string
  default     = "ap-southeast-1"
}

variable "vpc_cidr" {
  description = "Private VPC CIDR block."
  type        = string
  default     = "10.42.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "Isolated private subnet CIDRs hosting 7-port microservices."
  type        = list(string)
  default     = ["10.42.10.0/24", "10.42.20.0/24"]
}

variable "cloudflare_edge_cidrs" {
  description = "Restricted Cloudflare edge CIDR ranges allowed to reach ALB HTTPS 443."
  type        = list(string)
  default     = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22"]
}

variable "ecosystem_service_ports" {
  description = "Complete 7+ port microservice map inside private subnets."
  type        = map(number)
  default = {
    web_dashboard = 3000
    ai_defense    = 4001
    anti_scam     = 4002
    bot_gateway   = 4003
    soc_ops_hub   = 4004
    proxy_gateway = 4005
    mcp_firewall  = 4006
    threat_intel  = 4007
  }
}

variable "audit_log_retention_days" {
  description = "Mandatory audit retention window (days) per NHNN TT50/2024 & Decree 13/2023."
  type        = number
  default     = 365
}

variable "tls_ssl_policy" {
  description = "Minimum TLS 1.3 security policy enforced on Edge ALB."
  type        = string
  default     = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

variable "cloudflare_zone_id" {
  description = "Cloudflare Zone ID injected via CI/Vault secret."
  type        = string
  sensitive   = true
}

variable "primary_domain" {
  description = "Public domain served behind Cloudflare Edge WAF & Turnstile."
  type        = string
  default     = "shield.aidefense-vn.example"
}

variable "db_master_username" {
  description = "PostgreSQL least-privilege application owner username."
  type        = string
  default     = "aid_sec_admin"
  sensitive   = true
}
