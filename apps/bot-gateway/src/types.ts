import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";

export type BotPlatform = "TELEGRAM" | "ZALO" | "SLACK" | "DISCORD";

export interface BotStreamEvent {
  id: string;
  timestamp: string;
  platform: BotPlatform | "FAMILY_HUB";
  eventType:
    | "MESSAGE_ANALYZED"
    | "RECEIPT_ANALYZED"
    | "ENTERPRISE_DLP_ALERT"
    | "FAMILY_CASCADE_ALERT"
    | "FAMILY_PAIRED"
    | "PANIC_LOCK_TRIGGERED";
  severity: RiskLevel;
  verdict: ActionVerdict | string;
  riskScore: number;
  title: string;
  detail: string;
  groupId?: string;
  incidentSha256?: string;
  viaLiveBackend: boolean;
  latencyMs: number;
}

export interface UnifiedScamAnalysis {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  category: string;
  redFlags: string[];
  extractedUrls: string[];
  decodedText?: string;
  urgentAdvice: string;
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}

export interface UnifiedUrlAnalysis {
  extractedUrl: string | null;
  domain: string | null;
  verdict: "OFFICIAL_SAFE" | "LOW_RISK" | "SUSPICIOUS" | "DANGEROUS_PHISHING";
  riskScore: number;
  riskLevel: RiskLevel;
  impersonatedBrand: string | null;
  flags: string[];
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}

export interface UnifiedReceiptAnalysis {
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  suspicionScore: number;
  riskLevel: RiskLevel;
  detectedEditors: string[];
  dqtSignature: string;
  forensicSignals: string[];
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}

export interface UnifiedGuardAnalysis {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  attackType: string;
  sanitizedPrompt: string;
  piiCount: number;
  matchedRules: string[];
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}

export interface UnifiedEnterpriseScan {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  dlpFindings: { cls: string; severity: RiskLevel; maskedValue: string }[];
  codeFindings: { line: number; cweId: string; title: string; fix: string }[];
  sanitizedSnippet: string;
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}
