import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";

export type BotPlatform = "TELEGRAM" | "ZALO" | "SLACK" | "DISCORD" | "MESSENGER" | "TELCO_SMS";

export interface BotStreamEvent {
  id: string;
  timestamp: string;
  platform: BotPlatform | "FAMILY_HUB";
  eventType:
    | "MESSAGE_ANALYZED"
    | "RECEIPT_ANALYZED"
    | "WAV_DEEPFAKE_ANALYZED"
    | "TELCO_SMS_BLOCKED"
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

export interface UnifiedAudioAnalysis {
  verdict: "LIKELY_HUMAN" | "SUSPICIOUS_SYNTHETIC" | "HIGH_DEEPFAKE_RISK";
  deepfakeScore: number;
  riskLevel: RiskLevel;
  sampleRateHz: number;
  channels: number;
  durationSec: number;
  voiceSignals: string[];
  threeHumanChallenges: string[];
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}
