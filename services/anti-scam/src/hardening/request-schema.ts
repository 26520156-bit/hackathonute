import { HttpSecurityError } from "@hackathon/security-core";

/**
 * Kiểm tra kiểu, độ dài và khoảng giá trị của mọi body trước khi vào engine.
 * Trần độ dài là lớp chặn ReDoS chính: nhiều biểu thức chạy theo bình phương độ dài đầu vào, gồm cả
 * các biểu thức trong @hackathon/security-core mà M3 không được sửa (redactPiiForLlm: 20.000 ký tự mất 150 ms).
 * Trường không có trong bảng bị bỏ, nên client không nhét thêm được tham số nội bộ.
 */
type Rule = (value: unknown, path: string) => unknown;

const fail = (path: string, reason: string): never => {
  throw new HttpSecurityError(400, "INVALID_FIELD", `Trường '${path}' ${reason}.`);
};

const str = (max: number): Rule => (v, p) =>
  typeof v !== "string" ? fail(p, "phải là chuỗi") : v.length > max ? fail(p, `dài quá ${max} ký tự`) : v;
const oneOf = (...allowed: string[]): Rule => (v, p) =>
  typeof v === "string" && allowed.includes(v) ? v : fail(p, `phải là một trong: ${allowed.join(", ")}`);
const num = (min: number, max: number): Rule => (v, p) =>
  typeof v === "number" && v >= min && v <= max ? v : fail(p, `phải là số từ ${min} đến ${max}`);
const bool: Rule = (v, p) => (typeof v === "boolean" ? v : fail(p, "phải là true hoặc false"));
const list = (max: number, item: Rule): Rule => (v, p) =>
  !Array.isArray(v) ? fail(p, "phải là mảng") : v.length > max ? fail(p, `có quá ${max} phần tử`) : v.map((x, i) => item(x, `${p}[${i}]`));
const obj = (fields: Record<string, Rule>): Rule => (v, p) => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return fail(p, "phải là object");
  const clean: Record<string, unknown> = {};
  for (const [key, rule] of Object.entries(fields)) {
    const value = (v as Record<string, unknown>)[key];
    // null được coi như không gửi, đúng cách các engine vẫn hiểu.
    if (value !== undefined && value !== null) clean[key] = rule(value, p ? `${p}.${key}` : key);
  }
  return clean;
};
const either = (a: Rule, b: Rule, pick: (v: unknown) => boolean): Rule => (v, p) => (pick(v) ? a : b)(v, p);

const isString = (v: unknown) => typeof v === "string";
const NAME = str(300);
const URL_TEXT = str(4_096);
const SHORT_TEXT = str(2_000);
const MESSAGE = str(10_000);
const AMOUNT = num(0, 1e13);
/** Body tối đa 6 MB đã chặn ở readLimitedBody; đây chỉ là chốt kiểu dữ liệu. */
const FILE_BASE64 = str(6 * 1024 * 1024);

const RECEIPT = {
  fileName: NAME, mimeType: str(100), imageBase64: FILE_BASE64, claimedAmountVnd: AMOUNT, noteText: SHORT_TEXT,
};

const SCHEMAS: Record<string, Record<string, Rule>> = {
  "analyze-message": {
    text: MESSAGE, channel: oneOf("SMS", "ZALO", "TELEGRAM", "MESSENGER", "VOICE_TRANSCRIPT", "WEB"), senderId: NAME,
  },
  "analyze-url": { urlOrText: URL_TEXT },
  "analyze-receipt": RECEIPT,
  // elaPixelProbe chỉ dành cho test gọi thẳng hàm: qua JSON nó không còn là Uint8Array.
  "analyze-receipt-deep": {
    ...RECEIPT, bankNameHint: NAME, transactionRef: NAME, formattedAmountText: NAME, amountInWords: NAME, timestampText: NAME,
    ocrText: MESSAGE,
  },
  "inspect-vietqr": { qrPayload: URL_TEXT },
  "analyze-deepfake-call": {
    transcript: MESSAGE, claimedIdentity: str(40), callerNumber: str(40), callDurationSec: num(0, 86_400), lipSyncLagMs: num(0, 60_000),
    videoArtifacts: list(20, NAME), abnormalBlink: bool, rigidFrame: bool, droppedEarlyReason: SHORT_TEXT, requestedAmountVnd: AMOUNT,
    recipientNameMatchesCaller: bool,
  },
  "analyze-apk": {
    fileName: NAME, packageName: NAME, downloadUrl: URL_TEXT, permissions: list(200, str(200)), apkHeaderBase64: str(200_000),
  },
  "format-bot-reply": {
    kind: oneOf("message", "url", "receipt", "vietqr", "deepfake", "apk"), recipientRole: oneOf("ELDERLY", "CITIZEN", "ENTERPRISE"),
    result: obj({
      riskScore: num(0, 100), suspicionScore: num(0, 100), riskLevel: oneOf("LOW", "MEDIUM", "HIGH", "CRITICAL"),
      redFlags: list(50, SHORT_TEXT), flags: list(50, SHORT_TEXT), forensicSignals: list(50, SHORT_TEXT), warnings: list(50, SHORT_TEXT),
      detectedSignals: list(50, SHORT_TEXT),
    }),
  },
  "graph/investigate": { query: NAME, maxHops: num(0, 10) },
  "analyze-crypto-scam": {
    text: MESSAGE, url: URL_TEXT, txDataHex: str(20_000), txMethodName: NAME, spenderAddress: NAME, claimedDailyReturnPct: num(-1e6, 1e6),
  },
  "analyze-email": {
    from: NAME, replyTo: NAME, returnPath: NAME, authenticationResults: SHORT_TEXT, subject: SHORT_TEXT, body: MESSAGE,
    attachments: list(50, either(NAME, obj({ fileName: NAME, mimeType: str(100) }), isString)), expectedPartnerDomains: list(50, NAME),
  },
  "analyze-html-dom": { url: URL_TEXT, htmlSnapshot: str(250_000) },
  "omega/binary-forensics": {
    fileName: NAME, imageBase64: FILE_BASE64,
    rgbaProbe: obj({ width: num(1, 2_000), height: num(1, 2_000), rgbaBase64: FILE_BASE64, rgba: list(1_000_000, num(0, 255)) }),
  },
  "omega/nlp-classify": { text: MESSAGE },
  "omega/dojo/grade": {
    playerName: str(80), answers: list(100, obj({ scenarioId: str(80), selectedIndex: num(0, 20) })),
  },
  "prod/analyze-audio-wav": { fileName: NAME, wavBase64: FILE_BASE64 },
  "prod/inspect-domain-live": { urlOrDomain: URL_TEXT, liveNetworkCheck: bool, offlineMode: bool },
  "prod/verify-ecommerce": {
    messageText: MESSAGE, trackingCode: str(100), carrier: str(30), trackingUrl: URL_TEXT, productName: NAME, listedPriceVnd: AMOUNT,
    depositRequiredOffPlatform: bool,
  },
  "v2/analyze-pdf-document": { pdfBase64: FILE_BASE64, fileName: NAME, extractedTextHint: MESSAGE },
  "v2/verify-cccd-logic": {
    cccdNumber: str(40), claimedBirthYear: either(str(10), num(0, 9_999), isString), claimedGender: str(10), claimedProvince: str(80),
    referenceYear: num(1900, 2200),
  },
  "v3/correlate-killchain": {
    channel: oneOf("SMS", "ZALO", "TELEGRAM", "PHONE_CALL", "EMAIL", "WEB"), messageText: MESSAGE, url: URL_TEXT, pdfBase64: FILE_BASE64,
    pdfFileName: NAME, cccdNumber: str(40), claimedBirthYear: num(0, 9_999), claimedGender: str(10), claimedProvince: str(80),
    apkFileName: NAME, callTranscript: MESSAGE, suspectAccount: str(40), suspectBank: str(80), lossAmountVnd: AMOUNT,
  },
  "v3/inspect-brand-55": { urlOrDomain: URL_TEXT },
  "v3/legal-selfcheck": {},
};

const PREFIX = "/api/v1/scam/";
const compiled = new Map(Object.entries(SCHEMAS).map(([route, fields]) => [PREFIX + route, obj(fields)]));

export const SCHEMA_ROUTES: readonly string[] = [...compiled.keys()];

/** Trả về bản sao chỉ gồm các trường đã kiểm tra; ném HttpSecurityError 400 khi sai. */
export function validateBody<T extends object>(pathname: string, body: T): T {
  const rule = compiled.get(pathname);
  if (!rule) throw new Error(`Thiếu schema cho ${pathname}`);
  return rule(body, "") as T;
}
