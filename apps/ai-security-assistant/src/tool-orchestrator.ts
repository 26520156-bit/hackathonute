import type { LlmGatewayInspectResponse, PhishingUrlAnalyzeResponse, ScamMessageAnalyzeResponse } from "@hackathon/contracts";
import {
  CircuitBreaker,
  analyzeScamMessageBaseline,
  clampRiskScore,
  enforceRiskFloor,
  inspectPhishingUrl,
  riskLevelFromScore,
  sanitizeRagContextChunks,
} from "@hackathon/security-core";
import type { JobScamAnalysisResponse } from "../../../services/live-voice-job-guard/src/job-scam-engine";
import { auditComplianceText, verifyLegalCitations, type AuditTextResult } from "../../../services/vn-legal-compliance-engine/src/compliance-auditor";
import { ALL_VN_STATUTES, type VnStatuteArticle } from "../../../services/vn-legal-compliance-engine/src/vn-statute-kb";
import { CATEGORY_TO_TOPIC, SCAM_TOPICS } from "./scam-knowledge";
import { findSecurityTopics } from "./security-knowledge";
import { fold, isTrustedHost, maskPii, type AssistantMode, type Lang } from "./text-guard";

/**
 * Bước 2: đọc ý định trong câu hỏi rồi chạy song song các công cụ phù hợp. Dịch vụ nào không trả lời
 * thì bộ luật tại chỗ thay thế, và thẻ bằng chứng ghi rõ kết quả đến từ đâu.
 */

export type ToolId = "anti_scam_message" | "phishing_url" | "job_scam" | "vn_legal" | "ai_security_kb";
export type ServiceId = "ai-defense" | "anti-scam" | "vn-legal" | "voice-job";

export interface ToolEvidence {
  tool: ToolId;
  label: string;
  source: "live" | "local";
  latencyMs: number;
  riskScore: number | null;
  riskLevel: string | null;
  summary: string;
  findings: string[];
  /** Chủ đề lừa đảo suy ra từ kết quả, dùng để chọn lời khuyên. */
  topic: string | null;
  /** Tên miền bị đánh dấu nguy hiểm, câu trả lời không được để bấm vào. */
  flaggedHosts: string[];
  /** Điều luật và đoạn kiến thức đưa vào ngữ cảnh cho AI. */
  context: string[];
}

// ---------------------------------------------------------------------------
// Gọi dịch vụ nội bộ
// ---------------------------------------------------------------------------

const SERVICE_URL: Record<ServiceId, () => string> = {
  "ai-defense": () => process.env.AI_DEFENSE_URL || "http://localhost:4001",
  "anti-scam": () => process.env.ANTI_SCAM_URL || "http://localhost:4002",
  "vn-legal": () => process.env.VN_LEGAL_URL || "http://localhost:4010",
  "voice-job": () => process.env.VOICE_JOB_URL || "http://localhost:4011",
};
const TOOL_TIMEOUT_MS = 1_500;
const breakers = Object.fromEntries(
  (Object.keys(SERVICE_URL) as ServiceId[]).map((id) => [id, new CircuitBreaker(id, 2, 15_000)]),
) as Record<ServiceId, CircuitBreaker>;

async function callService<T>(service: ServiceId, path: string, body: unknown): Promise<T | null> {
  return breakers[service].execute<T | null>(
    async () => {
      const res = await fetch(`${SERVICE_URL[service]().replace(/\/+$/, "")}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(TOOL_TIMEOUT_MS),
        redirect: "error",
      });
      if (!res.ok) throw new Error(`HTTP_${res.status}`);
      const json = (await res.json()) as { data?: T };
      return (json?.data ?? json) as T;
    },
    () => null,
  );
}

export async function remoteInjectionCheck(text: string, mode: AssistantMode): Promise<LlmGatewayInspectResponse | null> {
  const data = await callService<LlmGatewayInspectResponse>("ai-defense", "/api/v1/defense/inspect-prompt", {
    prompt: text,
    mode: mode === "security" ? "ENTERPRISE_STRICT" : "CITIZEN_ASSISTANT",
    redactPiiBeforeLlm: true,
  });
  return data && typeof data.verdict === "string" && Number.isFinite(data.riskScore) ? data : null;
}

// ---------------------------------------------------------------------------
// Nhận ý định
// ---------------------------------------------------------------------------

const URL_IN_TEXT_RE = /\bhttps?:\/\/[^\s<>"'`]+|(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|net|org|vn|xyz|top|click|icu|vip|cc|tk|ml|ga|cf|gq|loan|work|buzz|sbs|shop|info|online|site|app|link|live|pro|asia|me|io|co)(?:\/[^\s<>"'`]*)?(?![\w.-]*@)/gi;
const APK_RE = /[\w.-]+\.(?:apk|xapk|exe|msi|scr)\b/i;
const MONEY_OR_PRESSURE_RE =
  /\b(?:otp|chuyen (?:tien|khoan|ngay|gap|cho (?:a|anh|em|chi|bo may|tao)|bo may)|nap tien|dat coc|muon tien|vay tien|ma xac (?:thuc|nhan)|6 so vua gui|mat khau|cong an|vien kiem sat|toa an|lenh bat|khoa (?:tai khoan|the|sim)|phong toa|trung thuong|nhan thuong|giu bi mat|dung noi (?:voi )?(?:ai|con cai)|send money|wire|gift card|verification code|arrest|police|verify your account)\b/;
const JOB_RE =
  /(?<!truc )\btuyen (?!bo\b|duong|truyen|giao|an\b|chon)|\b(?:viec lam|viec nhe|luong cao|cong tac vien|lam nhiem vu|hoa hong|ung tuyen|nha tuyen dung|chot don|job|recruit\w*|salary|hiring|employer)\b/;
const LEGAL_RE =
  /\b(?:luat|dieu \d+|nghi dinh|thong tu|quyet dinh|bo luat|blhs|phap ly|hinh su|muc phat|xu phat|to giac|to cao|trinh bao|a05|don trinh bao|nd ?13|qd ?2345|2345|legal|law|decree|penal|fine|article \d+|tuan thu|compliance|dpia|gdpr)\b/;
const AI_SECURITY_RE =
  /\b(?:llm\d*|rag|mcp|prompt|jailbreak|red[- ]?team\w*|owasp|gateway|embedding|model|agent|ai defense|system prompt|canary|pii|token|api key|deepfake|zero trust|su co|ransomware|phishing|bec)\b/;

const LEARNING_RE = /\b(?:la gi|the nao|nhu nao|lam sao|bao nhieu|tai sao|vi sao|o dau|khi nao|co sao khong|co nen|co duoc khong|what|how|why|when|where|explain|giai thich)\b/;
/** Bên kia đang đòi một hành động có hậu quả. */
const DEMAND_RE =
  /\b(?:chuyen (?:tien|khoan|truoc|ngay|gap|lai|phi|coc)|nap|dong (?:phi|tien|coc)|coc|tra (?:lai|tien|truoc)|bam|click|link|lien ket|cai|tai app|otp|mat khau|chia se man hinh|cccd|can cuoc|send|transfer|pay|deposit|install|password|code)\b/;

/** Có một vụ việc cụ thể để đánh giá, khác với câu hỏi kiến thức chung. */
const INCIDENT_RE =
  /\bnhan ?:|\b(?:co nguoi (?:nhan|goi|bao|doi|nho)|nhan (?:duoc|dc)|goi (?:cho|den|toi|bao|noi)|nhan tin|nhan cho|gui (?:cho|den|toi|minh)|(?:bao|nho|ru|moi) (?:toi|minh|em|con|me|bo|la|chuyen|nap|dong|dau tu|cai|tai|gui|tra)|yeu cau|doi (?:toi|minh|em|tien|chuyen|tra|lai|coc|phi)|bat (?:toi|minh|em|chuyen|nap)|du (?:toi|minh)|tu xung|xung la|de doa|doa|tin nhan nay|tin nay|link nay|website nay|trang nay|co phai lua|lua dao khong|co sao khong|co that khong|dang tin khong|dua (?:em|anh|minh|toi) ma otp|chuyen (?:cho (?:a|anh)|bo may) \d|received|got a (?:message|call|text)|(?:called|texted|messaged|told|asked|emailed) me|says? (?:my|i|he|she|they)|is (?:this|it) (?:a )?(?:scam|legit|real|safe))\b/;
/** "Tôi tự nhập vào app có sao không": tự mình làm, không có ai đòi. */
const OWN_ACTION_RE = /\b(?:toi|minh|em) tu (?:nhap|mo|vao|dang nhap|bam)\b.{0,40}\bco sao khong\b/;
const IMPERATIVE_BAIT_RE =
  /\b(?:quy khach|kinh gui|vui long|click|bam vao|truy cap (?:ngay|link|vao)|de (?:tranh|khong) bi|lien he ngay|chuyen (?:ngay|gap)|nap (?:ngay|them)|cung cap (?:ma|otp)|doc (?:ma|otp)|dear customer|your account (?:has|will|is)|click (?:here|the link)|act now|nhan ngay)\b/;

export interface RoutePlan {
  tools: ToolId[];
  urls: string[];
  /** Câu này mô tả hoặc dán một vụ việc cụ thể, nên được hiện kết luận lớn. */
  inspecting: boolean;
}

export function extractUrls(text: string): string[] {
  const found = (text.match(URL_IN_TEXT_RE) ?? []).map((u) => u.replace(/[.,;:!?)\]]+$/, ""));
  const apk = APK_RE.exec(text)?.[0];
  if (apk && !found.some((u) => u.includes(apk))) found.push(apk);
  return [...new Set(found)].slice(0, 5);
}

export function planTools(rawText: string, mode: AssistantMode): RoutePlan {
  const text = fold(rawText);
  const urls = extractUrls(rawText);
  const incident = (INCIDENT_RE.test(text) && !OWN_ACTION_RE.test(text)) || IMPERATIVE_BAIT_RE.test(text);
  const pressure = MONEY_OR_PRESSURE_RE.test(text);
  const job = JOB_RE.test(text);
  const ai = AI_SECURITY_RE.test(text) || findSecurityTopics(text, 1).length > 0;
  const knownTopic = SCAM_TOPICS.some((t) => t.match.test(text));
  // Ở chế độ doanh nghiệp, hỏi về "phishing" hay "OTP" là hỏi kiến thức trừ khi có vụ việc cụ thể.
  const scamQuestion = mode === "scam" ? pressure || incident || (knownTopic && !job) : incident && (pressure || knownTopic || urls.length > 0);

  const tools: ToolId[] = [];
  if (scamQuestion) tools.push("anti_scam_message");
  if (urls.length > 0) tools.push("phishing_url");
  if (job) tools.push("job_scam");
  if (LEGAL_RE.test(text)) tools.push("vn_legal");
  if (ai && (mode === "security" || /\b(?:prompt|llm\d*|rag|mcp|jailbreak|owasp|red[- ]?team\w*)\b/.test(text))) tools.push("ai_security_kb");
  const learning = LEARNING_RE.test(text);
  // Tin rao thường kết bằng câu hỏi ("muốn kiếm thêm không?"). Người đang tự hỏi thì xưng tôi, mình, em.
  const asksForSelf = /\?\s*$/.test(text) && !(DEMAND_RE.test(text) && !/\b(?:toi|minh|em|co phai|i|my|is (?:this|it))\b/.test(text));
  const statement = !learning && !asksForSelf && text.length > 20 && (pressure || job || knownTopic) && mode === "scam";
  return { tools, urls, inspecting: urls.length > 0 || incident || statement };
}

// ---------------------------------------------------------------------------
// Công cụ
// ---------------------------------------------------------------------------

/** Bổ sung cho bộ luật chung: bắt được cả tin gõ không dấu và các kịch bản bộ luật chung chưa có. */
const FOLDED_SCAM_RULES: readonly { weight: number; label: Record<Lang, string>; pattern: RegExp }[] = [
  { weight: 65, label: { vi: "Đòi mã OTP, 6 số xác thực hoặc mật khẩu", en: "Asks for an OTP or password" }, pattern: /\b(?:doc|dua|cung cap|gui|nhap|cho (?:toi|minh|em|xin)|xin|send|share|give|read|tell)\b.{0,28}\b(?:(?:ma )?(?:otp|ma xac (?:thuc|nhan)|mat khau|pin|password|verification code|one[- ]time (?:code|password))|6\s*so\s*(?:vua gui|ve may|sms|xac thuc)?)\b/ },
  { weight: 65, label: { vi: "Đòi chuyển khoản số tiền bất thường hoặc hối thúc qua tin nhắn/lời nói", en: "Demands an unusual or urgent money transfer" }, pattern: /\b(?:chuyen|ck)\s+(?:cho\s+)?(?:a|anh|em|chi|bo may|tao|ngay|gap|lien)\s*(?:\d+(?:[.,]\d+)?\s*(?:tr|trieu|cu|ty|k|nghin|ngan|dong|vnd|d\b)|\d{6,})\b/ },
  { weight: 55, label: { vi: "Xưng là cơ quan công an, kiểm sát, tòa án", en: "Claims to be the police, a prosecutor or a court" }, pattern: /\b(?:cong an|vien kiem sat|toa an|can bo dieu tra|police|prosecutor)\b.{0,90}\b(?:chuyen|rua tien|lenh bat|bat giam|phong toa|bi mat|tai khoan|lien quan|dieu tra|money|arrest|transfer|account)\b/ },
  { weight: 45, label: { vi: "Bắt chuyển tiền gấp", en: "Pushes for an urgent transfer" }, pattern: /\b(?:chuyen (?:tien |khoan )?(?:ngay|gap|lien)|ngay lap tuc|trong vong \d+ (?:phut|gio)|neu khong se|act now|urgent(?:ly)?|immediately|within \d+ (?:minutes|hours))\b/ },
  { weight: 45, label: { vi: "Yêu cầu giữ bí mật với người nhà, con cái", en: "Demands that you keep it secret" }, pattern: /\b(?:(?:khong|dung|cam) (?:duoc )?(?:noi|ke|cho ai)|dung noi (?:voi )?(?:con cai|vo chong|nguoi nha)|giu bi mat|do not tell|don'?t tell|keep (?:this|it) (?:a )?secret|confidential)\b/ },
  { weight: 55, label: { vi: "Dụ cài ứng dụng hoặc chia sẻ màn hình", en: "Asks you to install an app or share your screen" }, pattern: /\b(?:cai|tai|install|download)\b.{0,30}\b(?:app|ung dung|apk|phan mem|vneid|teamviewer|anydesk|ultraview\w*)\b|\bchia se man hinh\b/ },
  { weight: 60, label: { vi: "Phải nạp hoặc đóng tiền trước mới được nhận tiền", en: "You must pay before you can receive money" }, pattern: /\b(?:nap|dong|chuyen|coc|pay|deposit)\b.{0,40}\b(?:de (?:rut|nhan|mo khoa|giai ngan|duoc)|moi (?:duoc|rut|nhan)|truoc khi (?:nhan|rut|giai ngan)|(?:to|before).{0,10}(?:withdraw|receive|unlock|claim))\b/ },
  { weight: 50, label: { vi: "Xin tiền với lý do cấp cứu, tai nạn", en: "Asks for money over an accident or hospital emergency" }, pattern: /\b(?:cap cuu|tai nan|vien phi|mo gap|hospital|accident)\b.{0,70}\b(?:chuyen|tien|ck|money|pay|transfer)\b/ },
  { weight: 45, label: { vi: "Dọa khóa tài khoản, thẻ hoặc SIM", en: "Threatens to lock an account, card or SIM" }, pattern: /\b(?:tai khoan|the|sim|thue bao|account|card)\b.{0,40}\b(?:bi khoa|se khoa|khoa (?:vinh vien|trong)|tam khoa|phong toa|suspend\w*|locked|blocked)\b/ },
  { weight: 50, label: { vi: "Cam kết lãi hoặc thu nhập cao bất thường", en: "Promises unusually high returns" }, pattern: /\b(?:cam ket (?:lai|loi nhuan)|lai \d+ ?% ?(?:\/|moi|mot)? ?(?:ngay|tuan|thang)|x\d+ (?:tai khoan|von)|guaranteed (?:profit|return)\w*|\d+% (?:daily|weekly|a day|per day))/ },
];

const JOB_RULES: readonly { weight: number; label: Record<Lang, string>; pattern: RegExp }[] = [
  { weight: 60, label: { vi: "Bắt nạp hoặc đóng tiền để được làm việc", en: "You must pay to get the job" }, pattern: /\b(?:nap|dong|coc|chuyen)\b.{0,24}\b(?:tien|phi|coc|truoc|\d)|\bphi (?:ho so|dao tao|dong phuc|giu cho|bao hiem)\b|\b(?:pay|deposit|fee)\b/ },
  { weight: 50, label: { vi: "Làm nhiệm vụ, chốt đơn để nhận hoa hồng", en: "Tasks or fake orders that pay commission" }, pattern: /\b(?:lam nhiem vu|chot don|giat don|like (?:video|bai|tiktok)|danh gia (?:san pham|5 sao|khach san)|hoa hong|complete tasks?|commission)\b/ },
  { weight: 35, label: { vi: "Việc nhẹ, lương cao bất thường", en: "Unusually high pay for light work" }, pattern: /\bviec nhe\b|\bluong cao\b|\b(?:\d{3,4} ?k|\d{1,3} ?(?:tr|trieu)) ?(?:\/|mot|moi) ?(?:ngay|gio)\b|\$\d{3,} ?(?:\/|a|per) ?(?:day|hour)/ },
  { weight: 20, label: { vi: "Không cần kinh nghiệm, không phỏng vấn", en: "No experience and no interview needed" }, pattern: /\bkhong can (?:kinh nghiem|bang cap|phong van|dat coc)\b|\bno (?:experience|interview)\b/ },
  { weight: 20, label: { vi: "Chỉ liên hệ qua Zalo hoặc Telegram", en: "Contact only through Telegram or Zalo" }, pattern: /\b(?:zalo|telegram|whatsapp|viber)\b/ },
  { weight: 65, label: { vi: "Đưa ra nước ngoài làm việc, dễ bị cưỡng bức lao động", en: "Work abroad with a high risk of forced labour" }, pattern: /\b(?:campuchia|cambodia|myanmar|tam giac vang|bavet|sihanoukville|xuat canh)\b/ },
  { weight: 30, label: { vi: "Xin ảnh CCCD hoặc tài khoản ngân hàng ngay từ đầu", en: "Asks for your ID or bank account at the start" }, pattern: /\b(?:cccd|can cuoc|cmnd|anh the|so tai khoan|giu giay to|id card|passport|bank account)\b/ },
];

export interface JobScamResult {
  riskScore: number;
  findings: string[];
}

export function analyzeJobScam(text: string, lang: Lang): JobScamResult {
  const folded = fold(text);
  const hits = JOB_RULES.filter((r) => r.pattern.test(folded));
  const total = hits.reduce((sum, r) => sum + r.weight, 0);
  return { riskScore: clampRiskScore(total), findings: hits.map((r) => r.label[lang]) };
}

const LABELS: Record<ToolId, Record<Lang, string>> = {
  anti_scam_message: { vi: "Kiểm tra nội dung lừa đảo", en: "Scam message check" },
  phishing_url: { vi: "Kiểm tra liên kết", en: "Link check" },
  job_scam: { vi: "Kiểm tra tin tuyển dụng", en: "Job offer check" },
  vn_legal: { vi: "Tra cứu luật Việt Nam", en: "Vietnamese law lookup" },
  ai_security_kb: { vi: "Kho kiến thức an ninh AI", en: "AI security knowledge" },
};

type Partial_ = Omit<ToolEvidence, "tool" | "label" | "latencyMs">;
const empty = (source: "live" | "local"): Partial_ => ({
  source, riskScore: null, riskLevel: null, summary: "", findings: [], topic: null, flaggedHosts: [], context: [],
});

const clean = (value: unknown, max = 220) => maskPii(String(value ?? "")).text.replace(/\s+/g, " ").trim().slice(0, max);

const verdictText = (score: number, lang: Lang) =>
  score >= 60 ? (lang === "vi" ? "Nhiều dấu hiệu lừa đảo" : "Strong scam signs")
  : score >= 28 ? (lang === "vi" ? "Có điểm đáng ngờ" : "Some suspicious signs")
  : lang === "vi" ? "Chưa thấy dấu hiệu quen thuộc" : "No familiar signs found";

async function scamMessage(text: string, lang: Lang, inspecting: boolean): Promise<Partial_> {
  const remote = await callService<ScamMessageAnalyzeResponse>("anti-scam", "/api/v1/scam/analyze-message", { text, channel: "WEB" });
  const local = analyzeScamMessageBaseline(text);
  const folded = fold(text);
  const extra = FOLDED_SCAM_RULES.filter((r) => r.pattern.test(folded));
  const extraScore = extra.length ? Math.min(100, Math.max(...extra.map((r) => r.weight)) + 15 * (extra.length - 1)) : 0;
  const live = remote !== null && Number.isFinite(remote.riskScore) && Array.isArray(remote.redFlags);
  // Khớp kịch bản đã biết: có đòi tiền, mã hay bấm liên kết thì là nguy hiểm, chưa đòi thì mới đáng ngờ.
  const script = inspecting ? SCAM_TOPICS.find((t) => t.match.test(folded)) : undefined;
  const scriptScore = script ? (DEMAND_RE.test(folded) ? 60 : 35) : 0;
  // Điểm cao nhất thắng: dịch vụ ngoài không hạ được cảnh báo của bộ luật tại chỗ.
  const floor = Math.max(local.riskScore, extraScore, scriptScore);
  const { finalScore } = enforceRiskFloor(live ? remote.riskScore : 0, undefined, floor, riskLevelFromScore(floor));
  const category = live && remote.category !== "NONE" ? remote.category : local.category;
  const scriptFlag = script ? [lang === "vi" ? `Giống kịch bản ${script.title.vi}` : `Matches a known script: ${script.title.en}`] : [];
  const flags = lang === "vi"
    ? [...scriptFlag, ...extra.map((r) => r.label.vi), ...(live ? remote.redFlags : local.redFlags)]
    : [...scriptFlag, ...extra.map((r) => r.label.en)];
  return {
    ...empty(live ? "live" : "local"),
    riskScore: finalScore,
    riskLevel: riskLevelFromScore(finalScore),
    summary: verdictText(finalScore, lang),
    findings: [...new Set(flags.map((f) => clean(f)))].slice(0, 6),
    topic: script?.id ?? CATEGORY_TO_TOPIC[category] ?? null,
  };
}

/** Từ mồi hay gặp trong tên miền giả mà bộ luật chung chưa tính. */
const LURE_HOST_RE = /(?:otp|xac-?thuc|xac-?minh|verify|secure|login|dang-?nhap|hoan-?tien|hoan-?thue|trung-?thuong|nhan-?qua|uu-?dai|ho-?tro|vcb|tcb|bank|vneid|etax|dichvucong)/i;

async function phishingUrls(urls: string[], lang: Lang): Promise<Partial_> {
  const results = await Promise.all(
    urls.map(async (url) => {
      const target = /^https?:/i.test(url) || /\.(?:apk|xapk|exe|msi|scr)$/i.test(url) ? url : `https://${url}`;
      const local = inspectPhishingUrl(target);
      const lure = local.domain && !isTrustedHost(local.domain) && LURE_HOST_RE.test(local.domain);
      if (lure) {
        local.riskScore = Math.min(100, local.riskScore + 35);
        local.flags = [...local.flags, "Tên miền chứa từ mồi như xác thực, đăng nhập, ngân hàng nhưng không phải trang chính thức."];
      }
      const remote = await callService<PhishingUrlAnalyzeResponse>("anti-scam", "/api/v1/scam/analyze-url", { urlOrText: target });
      const live = remote !== null && Number.isFinite(remote.riskScore);
      const score = Math.max(local.riskScore, live ? remote.riskScore : 0);
      const winner = live && remote.riskScore >= local.riskScore ? remote : local;
      return { url: target, score, live, official: score < 28 && winner.verdict === "OFFICIAL_SAFE", winner };
    }),
  );
  const worst = results.reduce((a, b) => (b.score > a.score ? b : a));
  const host = worst.winner.domain ?? clean(worst.url, 60);
  const summary = worst.official
    ? lang === "vi" ? `${host} là tên miền chính thức của ${worst.winner.impersonatedBrand}` : `${host} is the official domain of ${worst.winner.impersonatedBrand}`
    : worst.score >= 28
      ? lang === "vi"
        ? `${host}${worst.winner.impersonatedBrand ? ` giả ${worst.winner.impersonatedBrand}` : " có dấu hiệu nguy hiểm"}`
        : `${host}${worst.winner.impersonatedBrand ? ` imitates ${worst.winner.impersonatedBrand}` : " looks dangerous"}`
      : lang === "vi" ? `Chưa thấy dấu hiệu xấu ở ${host}. Tôi không có tên miền này trong danh sách chính thức để đối chiếu` : `No bad signs on ${host}. It is not on my list of official domains, so I cannot confirm it`;
  const findings = results.flatMap((r) => (lang === "vi" ? r.winner.flags : r.score >= 28 ? [`${r.winner.domain ?? r.url}: risk ${r.score}/100`] : []));
  return {
    ...empty(results.some((r) => r.live) ? "live" : "local"),
    riskScore: worst.score,
    riskLevel: riskLevelFromScore(worst.score),
    summary: clean(summary),
    findings: [...new Set(findings.map((f) => clean(f)))].slice(0, 6),
    topic: worst.score >= 28 ? (/\.(?:apk|xapk|exe|msi)\b/i.test(worst.url) ? "apk-vneid" : "bank-otp") : null,
    flaggedHosts: [...new Set(results.filter((r) => r.score >= 28 && r.winner.domain).map((r) => (r.winner.domain as string).toLowerCase()))],
  };
}

async function jobScam(text: string, lang: Lang): Promise<Partial_> {
  const local = analyzeJobScam(text, lang);
  // offlineMode: dịch vụ này có thể tự gọi AI riêng, chậm hơn hạn chờ của công cụ.
  const remote = await callService<Pick<JobScamAnalysisResponse, "riskScore" | "triggeredPatterns">>("voice-job", "/api/v1/voice-job/job-scam/analyze", {
    description: text,
    offlineMode: true,
  });
  const live = typeof remote?.riskScore === "number" && Number.isFinite(remote.riskScore);
  const score = Math.max(local.riskScore, live ? clampRiskScore(remote?.riskScore as number) : 0);
  const remoteFlags = live && lang === "vi" && Array.isArray(remote?.triggeredPatterns) ? remote.triggeredPatterns.map((p) => p.titleVi) : [];
  return {
    ...empty(live ? "live" : "local"),
    riskScore: score,
    riskLevel: riskLevelFromScore(score),
    summary: verdictText(score, lang),
    findings: [...new Set([...local.findings, ...remoteFlags.map((f) => clean(f))])].slice(0, 6),
    topic: score >= 28 ? "job" : null,
  };
}

// --- Luật ---------------------------------------------------------------

interface IndexedStatute {
  statute: VnStatuteArticle;
  tokens: Map<string, number>;
}
const STOP = new Set("va la cua cho co khong duoc trong voi theo tu den mot cac nhung khi nao thi bi toi minh em anh ban gi the ve hay o tai ra vao nay do da se phai lam sao bao nhieu nghi dinh luat dieu khoan thong quyet so quy the and of to in is a an for on what how".split(" "));
const words = (text: string) => text.normalize("NFC").toLowerCase().split(/[^\p{L}\d]+/u).filter((t) => t.length > 1 && !STOP.has(fold(t)));

let statuteIndex: { items: IndexedStatute[]; df: Map<string, number> } | null = null;
function legalIndex() {
  if (statuteIndex) return statuteIndex;
  const df = new Map<string, number>();
  const items = ALL_VN_STATUTES.map((statute) => {
    const tokens = new Map<string, number>();
    const add = (text: string, weight: number) => {
      // Ghi cả dạng có dấu và không dấu, để "công thức" không khớp nhầm với "công an" khi người hỏi gõ đủ dấu.
      for (const t of words(text)) for (const form of [t, fold(t)]) tokens.set(form, Math.max(tokens.get(form) ?? 0, weight));
    };
    add(statute.obligations.join(" "), 1);
    add(statute.title, 2);
    add(statute.keywords.join(" "), 2);
    add(`${statute.documentCode} ${statute.article}`, 3);
    for (const t of tokens.keys()) df.set(t, (df.get(t) ?? 0) + 1);
    return { statute, tokens };
  });
  statuteIndex = { items, df };
  return statuteIndex;
}

export function searchStatutes(query: string, limit = 4): VnStatuteArticle[] {
  const { items, df } = legalIndex();
  // Số ngắn như "13" trùng với quá nhiều điều khoản. Số điều đã xử lý riêng ở dưới.
  const wanted = [...new Set(words(query))].filter((w) => !/^\d{1,2}$/.test(w));
  const wantedArticle = /\bdieu (\d+)\b/.exec(fold(query))?.[1];
  const scored = items
    .map(({ statute, tokens }) => {
      let score = 0;
      let matched = 0;
      for (const w of wanted) {
        const weight = tokens.get(w);
        if (!weight) continue;
        matched += 1;
        score += weight * Math.log(1 + items.length / (df.get(w) ?? 1));
      }
      if (wantedArticle && new RegExp(`\\b${wantedArticle}\\b`).test(statute.article)) score += 8;
      if (statute.status === "REPEALED") score *= 0.4;
      return { statute, score, matched };
    })
    .filter((x) => x.score > 5 && (x.matched >= 4 || x.matched >= wanted.length / 2 || wantedArticle !== undefined))
    .sort((a, b) => b.score - a.score);
  const best = scored[0]?.score ?? 0;
  return scored.filter((x) => x.score >= best * 0.45).slice(0, limit).map((x) => x.statute);
}

export const statuteLine = (s: VnStatuteArticle) =>
  `${s.article} ${s.documentCode} (${s.title.replace(/\s+—\s+/g, ", ")}): ${s.obligations.join(" ")}${s.criminalExposure ? ` Chế tài: ${s.criminalExposure}.` : ""}`;

/** Kho luật viết hoa và ghi ngày kiểu ISO, người đọc thường khó theo. */
export const plainLaw = (text: string) =>
  text.replace(/HẾT HIỆU LỰC/g, "hết hiệu lực").replace(/\b(\d{4})-(\d{2})-(\d{2})\b/g, "$3/$2/$1");

async function vnLegal(text: string, lang: Lang): Promise<Partial_> {
  const remote = await callService<AuditTextResult>("vn-legal", "/api/v1/legal/audit-text", { text });
  const live = Array.isArray(remote?.citationAudit?.citations);
  const audit = live ? (remote as AuditTextResult) : auditComplianceText({ text });
  const statutes = searchStatutes(text);
  const problems = audit.citationAudit.citations.filter((c) => c.status !== "VERIFIED_IN_FORCE");
  const findings = [
    ...problems.map((c) => `${plainLaw(c.explanation)}${c.replacedBy ? ` ${lang === "vi" ? "Thay bằng" : "Replaced by"}: ${c.replacedBy}.` : ""}`),
    ...statutes.map((s) => `${s.article} ${s.documentCode}`),
  ];
  const summary = problems.length
    ? lang === "vi" ? "Câu hỏi nhắc tới văn bản đã hết hiệu lực hoặc chưa xác minh" : "The question cites a repealed or unverified document"
    : statutes.length
      ? lang === "vi" ? `Tìm thấy ${statutes.length} điều luật liên quan` : `Found ${statutes.length} relevant provisions`
      : lang === "vi" ? "Không có điều luật khớp trong kho" : "No matching provision in the library";
  return {
    ...empty(live ? "live" : "local"),
    summary,
    findings: findings.map((f) => clean(f, 360)).slice(0, 6),
    context: statutes.map(statuteLine).concat(problems.map((c) => `${c.explanation} ${c.replacedBy ?? ""}`)),
  };
}

// --- Kiến thức an ninh AI -------------------------------------------------

interface RagHit { id: string; title: string; snippet: string; bm25Score: number }

async function aiSecurity(text: string, lang: Lang): Promise<Partial_> {
  const topics = findSecurityTopics(fold(text));
  const remote = await callService<{ hits?: RagHit[] }>("ai-defense", "/api/v1/defense/v2/rag/hybrid-search", { query: text, topK: 3 });
  const hits = Array.isArray(remote?.hits) ? remote.hits : null;
  // Tài liệu từ kho RAG cũng có thể bị cài lệnh, nên quét trước khi cho AI đọc.
  const { safeChunks } = sanitizeRagContextChunks(
    (hits ?? [])
      .filter((h) => h.bm25Score > 0)
      .map((h) => ({ id: String(h.id), content: `${h.title}: ${h.snippet}`.slice(0, 900) }))
      // Kho RAG còn giữ văn bản đã bãi bỏ như Nghị định 13. AI đọc phải sẽ nói là còn hiệu lực.
      .filter((h) => verifyLegalCitations(h.content).repealedCount === 0),
  );
  return {
    ...empty(hits ? "live" : "local"),
    summary: topics.length
      ? topics.map((t) => t.title[lang]).join("; ")
      : lang === "vi" ? "Không có mục khớp trong kho" : "No matching entry in the library",
    findings: topics.flatMap((t) => t.controls[lang].slice(0, 2)),
    context: [...topics.map((t) => `${t.title[lang]}. ${t.what[lang]} ${t.controls[lang].join(" ")}`), ...safeChunks.map((c) => c.content)],
  };
}

export interface ToolRunInput {
  /** Văn bản đã che thông tin cá nhân. */
  text: string;
  plan: RoutePlan;
  lang: Lang;
  /** Người dùng nói mình đã mất tiền hoặc lộ thông tin. */
  userLost: boolean;
  onEvidence?: (evidence: ToolEvidence) => void;
}

/** Câu hỏi kiến thức có nhắc "OTP" hay "công an" không phải là tin nhắn lừa, chấm điểm nó chỉ gây hoảng. */
function asQuestion(result: Partial_, lang: Lang): Partial_ {
  return {
    ...result,
    riskScore: null,
    riskLevel: null,
    findings: [],
    summary: lang === "vi" ? "Đây là câu hỏi chung, không có tin nhắn cụ thể để chấm điểm" : "This is a general question, so there is no message to score",
  };
}

export async function runTools({ text, plan, lang, userLost, onEvidence }: ToolRunInput): Promise<ToolEvidence[]> {
  const run: Record<ToolId, () => Promise<Partial_>> = {
    anti_scam_message: async () => {
      const result = await scamMessage(text, lang, plan.inspecting);
      return plan.inspecting || userLost ? result : asQuestion(result, lang);
    },
    phishing_url: () => phishingUrls(plan.urls, lang),
    job_scam: () => jobScam(text, lang),
    vn_legal: () => vnLegal(text, lang),
    ai_security_kb: () => aiSecurity(text, lang),
  };
  return Promise.all(
    plan.tools.map(async (tool) => {
      const started = performance.now();
      const evidence: ToolEvidence = { ...(await run[tool]()), tool, label: LABELS[tool][lang], latencyMs: 0 };
      evidence.latencyMs = Math.round((performance.now() - started) * 10) / 10;
      onEvidence?.(evidence);
      return evidence;
    }),
  );
}
