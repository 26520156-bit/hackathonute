# =============================================================================
# AI DEFENSE & ANTI-SCAM 2026 — CLOUDFLARE EDGE WAF, RATE LIMIT & TURNSTILE
# Protects :3000 Web Dashboard, :4001 AI Defense, :4002 Anti-Scam, :4003 Bot,
# :4004 CISO SOC Control Plane, :4005 Proxy, :4006 MCP Firewall, :4007 Intel.
# =============================================================================

resource "cloudflare_zone_settings_override" "zero_trust_tls" {
  zone_id = var.cloudflare_zone_id
  settings {
    ssl                      = "strict"
    min_tls_version          = "1.3"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
    tls_1_3                  = "zrt"
    brotli                   = "on"
    security_level           = "high"
    security_header {
      enabled            = true
      max_age            = 63072000
      include_subdomains = true
      preload            = true
      nosniff            = true
    }
  }
}

resource "cloudflare_ruleset" "edge_waf_owasp_shield" {
  zone_id     = var.cloudflare_zone_id
  name        = "AI Defense Edge WAF Custom Shield"
  description = "Blocks scanner probes (/.env, /.git), Prototype Pollution, SSRF/IMDS & oversized payloads."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules {
    action      = "block"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"/wp-admin\")"
    description = "Block scanner probes at Cloudflare Edge before hitting origin"
    enabled     = true
  }

  rules {
    action      = "block"
    expression  = "(http.request.body.raw contains \"__proto__\") or (http.request.body.raw contains \"169.254.169.254\") or (http.request.body.size gt 1048576)"
    description = "Block Prototype Pollution, Cloud IMDS SSRF, and >1MB Sponge DoS payloads"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "edge_api_rate_limit" {
  zone_id     = var.cloudflare_zone_id
  name        = "AI Defense & Anti-Scam Sliding Rate Limit"
  description = "Prevents Sponge Token-Flood and Guardian PIN brute-force attacks."
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    action      = "block"
    expression  = "(http.request.uri.path starts_with \"/api/v1/defense/\") or (http.request.uri.path starts_with \"/api/v1/scam/\") or (http.request.uri.path starts_with \"/api/soc/\")"
    description = "Enforce 90 req/min/IP across AI Defense, Anti-Scam & SOC APIs"
    enabled     = true
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = 90
      mitigation_timeout  = 120
    }
  }
}

resource "cloudflare_turnstile_widget" "anti_bot_shield" {
  account_id = "managed-via-vault-account-id"
  name       = "${var.project_name}-turnstile"
  domains    = [var.primary_domain]
  mode       = "managed"
  bot_fight_mode = true
}

resource "cloudflare_access_application" "ciso_soc_console_zero_trust" {
  zone_id          = var.cloudflare_zone_id
  name             = "CISO SOC Ops Control Plane (:4004)"
  domain           = "soc.${var.primary_domain}"
  type             = "self_hosted"
  session_duration = "4h"
  http_only_cookie_attribute = true
  same_site_cookie_attribute = "strict"
}
