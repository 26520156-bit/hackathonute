import type { IncomingMessage, ServerResponse } from "node:http";
import type { ApiEnvelope } from "@hackathon/contracts";
import { scoreBehavior } from "./behavioral-biometrics";
import { IntelInputError, enableRegistryPersistence, lookupIndicator, reportIndicator } from "./community-threat-registry";
import {
  createDossierForDashboard,
  evaluateTransferForDashboard,
  guardianChallengeForDashboard,
  guardianDecideForDashboard,
  lookupForDashboard,
  panicLockForDashboard,
  riskFusionForDashboard,
} from "./dashboard-format";
import { createEvidenceDossier } from "./evidence-dossier";
import {
  assessGuardedRiskFusion,
  createGuardianChallenge,
  decideGuardianChallenge,
  enableGuardianPersistence,
  panicLockAccount,
  registerPinWithProof,
} from "./guardian-escrow";
import { evaluateTransfer } from "./mule-velocity-shield";

export * from "./behavioral-biometrics";
export * from "./community-threat-registry";
export * from "./dashboard-format";
export * from "./evidence-dossier";
export * from "./guardian-escrow";
export * from "./mule-velocity-shield";
export * from "./risk-fusion-engine";

const PREFIX = "/api/v1/scam/intel/";
const MAX_BODY_CHARS = 256 * 1024;

const DASHBOARD_FUSION_FIELDS = [
  "dailyCumulativeVnd", "isNewRecipient", "hourOfDay", "prevLat", "prevLng", "currLat", "currLng",
  "elapsedMinutes", "activeCallOrAccessibility", "recentTransferCount15m",
];

// Mỗi hàm tự kiểm tra dữ liệu đầu vào, nên body chưa tin cậy được truyền thẳng.
// Request theo định dạng web-dashboard được nhận ra qua trường riêng của nó và trả về đúng định dạng đó.
const ROUTES = new Map<string, (body: any) => unknown>([
  ["lookup", (body) => ("identifier" in body ? lookupForDashboard(body) : lookupIndicator(body))],
  ["report", (body) => reportIndicator(body)],
  ["evaluate-transfer", (body) => ("transfersVnd" in body ? evaluateTransferForDashboard(body) : evaluateTransfer(body))],
  [
    "evidence-dossier",
    (body) =>
      "incidentTitle" in body || "incidentSummary" in body ? createDossierForDashboard(body) : createEvidenceDossier(body),
  ],
  ["behavioral-score", (body) => scoreBehavior(body)],
  [
    "risk-fusion",
    (body) => (DASHBOARD_FUSION_FIELDS.some((f) => f in body) ? riskFusionForDashboard(body) : assessGuardedRiskFusion(body)),
  ],
  ["guardian/challenge", (body) => ("account" in body ? guardianChallengeForDashboard(body) : createGuardianChallenge(body))],
  ["guardian/decide", (body) => ("challengeId" in body ? guardianDecideForDashboard(body) : decideGuardianChallenge(body))],
  [
    "guardian/panic-lock",
    (body) => ("account" in body || "challengeId" in body ? panicLockForDashboard(body) : panicLockAccount(body)),
  ],
  ["guardian/register-pin", (body) => registerPinWithProof(body)],
]);

/** Trả về null khi đường dẫn không thuộc Intel Hub để server xử lý tiếp. */
export function handleIntelHubRoute(method: string, pathname: string, rawBody: string): ApiEnvelope<unknown> | null {
  const started = performance.now();
  const path = pathname.split("?")[0];
  const route = path.startsWith(PREFIX) ? ROUTES.get(path.slice(PREFIX.length)) : undefined;
  if (!route) return null;

  const meta = (auditHash?: string): ApiEnvelope<unknown>["meta"] => ({
    requestId: crypto.randomUUID(),
    service: "anti-scam",
    latencyMs: Math.round(performance.now() - started),
    engine: "deterministic-rules-fallback",
    ...(auditHash ? { auditHash } : {}),
    timestamp: new Date().toISOString(),
  });
  const fail = (code: string, message: string): ApiEnvelope<unknown> => ({
    success: false,
    error: { code, message },
    meta: meta(),
  });

  if (method !== "POST") return fail("METHOD_NOT_ALLOWED", "Endpoint này chỉ nhận POST.");
  if (rawBody.length > MAX_BODY_CHARS) return fail("PAYLOAD_TOO_LARGE", "Nội dung gửi lên vượt quá 256KB.");

  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return fail("INVALID_JSON", "Body không phải JSON hợp lệ.");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return fail("INVALID_JSON", "Body phải là một JSON object.");
  }

  try {
    const data = route(body);
    const sealed = data as { seal?: { sealHash: string }; evidenceSha256?: string; auditHash?: string };
    return { success: true, data, meta: meta(sealed.seal?.sealHash ?? sealed.evidenceSha256 ?? sealed.auditHash) };
  } catch (err) {
    if (err instanceof IntelInputError) return fail(err.code, err.message);
    // Chỉ ghi tên lỗi: message có thể chứa PII từ request.
    console.error("[intel-hub] unexpected error:", err instanceof Error ? err.name : typeof err);
    return fail("INTERNAL_ERROR", "Lỗi nội bộ, vui lòng thử lại.");
  }
}

export function intelHubHttpStatus(envelope: ApiEnvelope<unknown>): number {
  if (envelope.success) return 200;
  switch (envelope.error?.code) {
    case "INVALID_CHALLENGE":
    case "INVALID_PIN":
      return 401;
    case "CHALLENGE_REPLAYED":
      return 409;
    case "CHALLENGE_EXPIRED":
      return 410;
    case "PANIC_LOCKED":
      return 423;
    case "COOLING_OFF_ACTIVE":
      return 425;
    case "PIN_LOCKED":
      return 429;
    case "METHOD_NOT_ALLOWED":
      return 405;
    case "PAYLOAD_TOO_LARGE":
      return 413;
    case "INTERNAL_ERROR":
      return 500;
    case "REGISTRY_FULL":
    case "PIN_STORE_UNAVAILABLE":
      return 503;
    default:
      return 400;
  }
}

/** Điểm nối mà services/anti-scam/src/index.ts gọi động; trả false khi đường dẫn không thuộc Intel Hub. */
export function handleIntelHubRequest(
  req: IncomingMessage,
  res: ServerResponse,
  ctx: { pathname: string; rawBody: string; secHeaders: Record<string, string> },
): boolean {
  enableRegistryPersistence();
  enableGuardianPersistence();
  const envelope = handleIntelHubRoute(req.method ?? "GET", ctx.pathname, ctx.rawBody);
  if (!envelope) return false;
  res.writeHead(intelHubHttpStatus(envelope), { "content-type": "application/json; charset=utf-8", ...ctx.secHeaders });
  res.end(JSON.stringify(envelope));
  return true;
}
