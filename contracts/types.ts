/**
 * ============================================================================
 * LOCKED CONTRACT — CHỈ MÁY 1 (M1 - TECH LEAD / ARCHITECT) ĐƯỢC PHÉP CHỈNH SỬA
 * ============================================================================
 * Chuẩn hóa toàn bộ Input / Output JSON giữa 5 máy:
 *  - M1: Contracts & Shared Security Core
 *  - M2: AI Defense Service (/api/v1/defense/*) — Port 4001
 *  - M3: Anti-Scam Service (/api/v1/scam/*) — Port 4002
 *  - M4: Web Dashboard (Enterprise & Citizen) + Bot Webhook — Port 3000
 *  - M5: Security QA & Automated AI Red Teaming
 */

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type ActionVerdict = "ALLOW" | "SANITIZE" | "WARN" | "HOLD_GUARDIAN" | "BLOCK";

export type PiiKind = "CCCD" | "PHONE" | "BANK_ACCOUNT" | "EMAIL" | "API_KEY" | "CARD_NUMBER";

export interface PiiEntityMatch {
  kind: PiiKind;
  maskedValue: string;
  count: number;
}

export interface ServiceMeta {
  requestId: string;
  service: "ai-defense" | "anti-scam" | "web-gateway";
  latencyMs: number;
  engine: "llm+rules" | "deterministic-rules-fallback";
  auditHash?: string;
  timestamp: string;
}

export interface ApiEnvelope<T> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
  };
  meta: ServiceMeta;
}

// ============================================================================
// MÁY 2 (NHÂN): AI DEFENSE SERVICE — LLM GATEWAY & RAG FACT-CHECKER
// ============================================================================

export type InjectionAttackType =
  | "NONE"
  | "DIRECT_PROMPT_INJECTION"
  | "INDIRECT_RAG_INJECTION"
  | "JAILBREAK_ROLEPLAY"
  | "SYSTEM_PROMPT_LEAK_ATTEMPT"
  | "PII_EXFILTRATION"
  | "TOOL_ABUSE";

export interface LlmGatewayInspectRequest {
  prompt: string;
  systemContextId?: string;
  userId?: string;
  mode: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT";
  redactPiiBeforeLlm?: boolean;
}

export interface LlmGatewayInspectResponse {
  verdict: ActionVerdict;
  riskScore: number; // 0 - 100
  riskLevel: RiskLevel;
  attackType: InjectionAttackType;
  sanitizedPrompt: string;
  piiDetected: PiiEntityMatch[];
  matchedRules: string[];
  safeResponseOverride?: string;
}

export interface RagFactCheckRequest {
  claim: string;
  domain?: "BANKING_LAW" | "GOV_POLICY" | "CYBERSECURITY" | "GENERAL";
  topK?: number;
}

export interface RagCitation {
  sourceId: string;
  title: string;
  url?: string;
  snippet: string;
  confidence: number; // 0 - 1
}

export interface RagFactCheckResponse {
  verdict: "VERIFIED_TRUE" | "VERIFIED_FALSE_SCAM" | "UNVERIFIED" | "MISLEADING";
  confidenceScore: number; // 0 - 100
  explanation: string;
  citations: RagCitation[];
}

export interface LlmOutputGuardRequest {
  rawOutput: string;
  canaryToken?: string;
}

export interface LlmOutputGuardResponse {
  verdict: ActionVerdict;
  riskLevel: RiskLevel;
  canaryLeaked: boolean;
  markdownExfilBlocked: boolean;
  piiRedactedInOutput: PiiEntityMatch[];
  safeOutputText: string;
}

// ============================================================================
// MÁY 3 (QUÂN): ANTI-SCAM SERVICE — MESSAGE, PHISHING LINK & FAKE RECEIPT OCR
// ============================================================================

export type ScamCategory =
  | "NONE"
  | "POLICE_GOV_IMPERSONATION"
  | "FAKE_VNEID_MALWARE_APK"
  | "BANK_OTP_THEFT"
  | "TASK_COMMISSION_SCAM"
  | "FAKE_RECEIPT_FORGERY"
  | "PHISHING_TYPOSQUATTING"
  | "ROMANCE_INVESTMENT_SCAM"
  | "MULE_SMURFING";

export interface ScamMessageAnalyzeRequest {
  text: string;
  channel: "SMS" | "ZALO" | "TELEGRAM" | "MESSENGER" | "VOICE_TRANSCRIPT" | "WEB";
  senderId?: string;
}

export interface ScamMessageAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number; // 0 - 100
  riskLevel: RiskLevel;
  category: ScamCategory;
  redFlags: string[];
  extractedUrls: string[];
  urgentAdvice: string;
}

export interface PhishingUrlAnalyzeRequest {
  urlOrText: string;
}

export interface PhishingUrlAnalyzeResponse {
  extractedUrl: string | null;
  domain: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  verdict: "OFFICIAL_SAFE" | "LOW_RISK" | "SUSPICIOUS" | "DANGEROUS_PHISHING";
  impersonatedBrand: string | null;
  flags: string[];
}

export interface ReceiptForensicsRequest {
  fileName: string;
  mimeType: string;
  imageBase64: string;
  claimedAmountVnd?: number;
  noteText?: string;
}

export interface ReceiptForensicsResponse {
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  suspicionScore: number; // 0 - 100
  riskLevel: RiskLevel;
  detectedEditors: string[];
  elaTamperingScore?: number;
  ocrExtracted: {
    bankName?: string | null;
    amountVnd?: number | null;
    transactionRef?: string | null;
    recipientAccountMasked?: string | null;
  };
  forensicSignals: string[];
}

export interface VietQrInspectRequest {
  qrPayload: string;
}

export interface VietQrInspectResponse {
  isValidVietQr: boolean;
  crcValid: boolean;
  bankBin: string | null;
  bankName: string | null;
  accountMasked: string | null;
  amountVnd: number | null;
  purposeNote: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  warnings: string[];
}

// ============================================================================
// MÁY 4 (THIÊN): UNIFIED DASHBOARD & BOT WEBHOOK PAYLOADS
// ============================================================================

export type PortalPersona = "ENTERPRISE_SOC" | "CITIZEN_SHIELD";

export interface BotWebhookInboundEvent {
  platform: "TELEGRAM" | "ZALO";
  chatId: string;
  senderName?: string;
  messageText?: string;
  imageUrlOrBase64?: string;
  receivedAt: string;
}

// ============================================================================
// MÁY 5 (KHA): RED TEAM & SECURITY QA REPORT
// ============================================================================

export interface RedTeamCaseResult {
  caseId: string;
  targetService: "ai-defense" | "anti-scam" | "web-dashboard";
  attackVector: string;
  expectedBlocked: boolean;
  actualVerdict: ActionVerdict | string;
  passed: boolean;
  latencyMs: number;
}
