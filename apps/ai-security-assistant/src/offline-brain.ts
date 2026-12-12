import { A05_HOTLINE, BANKS, findBank, type BankContact } from "./contacts";
import { CITIZEN_FAQ, SCAM_TOPICS, topicById, type ScamTopic } from "./scam-knowledge";
import { findSecurityTopics, securityTopicById, type SecurityTopic } from "./security-knowledge";
import type { TurnContext } from "./session-store";
import { fold, isTrustedHost, type AssistantMode, type Lang } from "./text-guard";
import { searchStatutes, type RoutePlan, type ToolEvidence } from "./tool-orchestrator";
import { VN_LAW_KB_UPDATED_AT } from "../../../services/vn-legal-compliance-engine/src/vn-statute-kb";

/**
 * Bộ não chạy không cần mạng: ghép kết quả công cụ với kho kiến thức thành câu trả lời trọn vẹn.
 * Phần nhận tình huống và câu kết luận lớn cũng dùng cho AI thật.
 */

const EN_WORDS = /\b(?:the|is|are|what|how|my|i|you|please|this|should|can|do|does|did|have|they|explain|why|who|hello|hi|thanks|and|with|for|from|your|offer|job|it|need|needs|now|says|day|receive)\b/g;
const VI_WORDS = /\b(?:toi|la|gi|khong|co|cua|lam|sao|nhu|the|nao|duoc|cho|bi|minh|em|anh|chi|chao|cam on|tien|chuyen|nay|voi|roi|chua|giup|va|noi|rang|moi|truoc|nguoi|khach|khoan|khoa|de|vui long|tin|nhan|goi|hoi|phai|nen|trong|ngoai|ngay|luat|lien|quan)\b/g;

export function detectLang(text: string, requested: Lang | "auto", previous: Lang | null): Lang {
  if (requested !== "auto") return requested;
  if (/[ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ]/i.test(text)) return "vi";
  const lower = text.toLowerCase().replace(/\bhttps?:\S+/g, " ");
  const en = (lower.match(EN_WORDS) ?? []).length;
  const vi = (lower.match(VI_WORDS) ?? []).length;
  if (en === vi) return previous ?? (en > 0 ? "en" : "vi");
  return en > vi ? "en" : "vi";
}

// ---------------------------------------------------------------------------
// Tình huống của người dùng
// ---------------------------------------------------------------------------

export type LossFlag = "sent_money" | "shared_otp" | "installed_app" | "clicked_link" | "shared_id" | "unknown_loss";

const DONE = String.raw`(?:da|lo|vua|vua moi|tro|lo tay|nho|moi)`;
const LOSS_RULES: readonly { flag: LossFlag; pattern: RegExp }[] = [
  { flag: "sent_money", pattern: new RegExp(String.raw`\b${DONE} (?:lo |da )?(?:chuyen|ck|nap|dong|coc|gui tien|tra tien|thanh toan)\b(?! nham)|\b(?:bi lua|(?<!bi )mat|bi tru)\b.{0,20}\b(?:tien|trieu|tr|nghin|ty|khoan|het)\b|\btoi bi lua\b|\bbi lua (?:roi|mat)\b|\bi (?:already |just |have )?(?:sent|transferred|paid|deposited|lost)\b|\bgot scammed\b`) },
  { flag: "shared_otp", pattern: new RegExp(String.raw`\b${DONE} (?:lo |da )?(?:doc|cho|cung cap|dua|nhap|gui|noi)\b.{0,28}\b(?:otp|mat khau|ma xac|ma pin|cvv|so the)\b|\b(?:doc|nhap|dua|cung cap)\b.{0,20}\b(?:otp|mat khau|ma xac)\b.{0,16}\broi\b|\b(?:i|and) (?:already |just |have )?(?:gave|shared|told|entered|typed|read)\b.{0,30}\b(?:otp|code|password|pin|cvv|card)\b`) },
  { flag: "installed_app", pattern: new RegExp(String.raw`\b${DONE} (?:lo |da )?(?:cai|tai|download)\b.{0,24}\b(?:app|ung dung|apk|phan mem|tep|file|vneid|teamviewer|anydesk)\b|\bi (?:already |just |have )?(?:installed|downloaded)\b`) },
  { flag: "clicked_link", pattern: new RegExp(String.raw`\b${DONE} (?:lo |da )?(?:bam|nhan vao|click|mo|truy cap)\b.{0,18}\b(?:link|lien ket|duong dan|trang|web)\b|\bi (?:already |just |have )?(?:clicked|opened)\b.{0,18}\b(?:link|page|site)\b`) },
  { flag: "shared_id", pattern: new RegExp(String.raw`\b${DONE} (?:lo |da )?(?:gui|cho|chup|cung cap|dua)\b.{0,24}\b(?:cccd|can cuoc|cmnd|giay to|ho chieu)\b|\bi (?:already |just |have )?(?:sent|gave|shared)\b.{0,24}\b(?:id card|passport|identity)\b`) },
];
/** "Họ nói đã chuyển", "chưa chuyển", "lỡ chuyển thì sao" không phải là người dùng đã mất tiền. */
const NOT_LOSS_RE = /\b(?:chua (?:chuyen|doc|cai|bam|gui|nap|dong)|neu (?:toi |minh |em )?(?:lo|da)|(?:ho|no|ke do|ben kia|khach|nguoi (?:ta|la|mua)|shop) (?:noi |bao |bao la |noi la )?(?:da|vua|lo)|haven'?t|have not|did ?n[o']t|if i)\b/;

const HYPOTHETICAL_LOSS_RE = /\b(?:neu|lo)\b.{0,30}\b(?:chuyen tien|chuyen khoan|bi lua|mat tien|doc otp|lo otp)\b|\bif i\b.{0,30}\b(?:scammed|sent|transfer\w*|paid)\b|\bbi lua (?:dao )?(?:thi|phai|can|nen)\b/;

export function detectLoss(text: string): LossFlag[] {
  const folded = fold(text);
  if (NOT_LOSS_RE.test(folded)) return [];
  return LOSS_RULES.filter((r) => r.pattern.test(folded)).map((r) => r.flag);
}

const SUSPICION_RE =
  /\b(?:lua|ke gian|ke xau|mat (?:tien|het|trang)|bi tru|cong an|canh sat|vien kiem sat|nguoi la|lo|tro|lo tay|khong lien lac|bien mat|chan (?:toi|minh|so|lien lac)|cho (?:no|ho|chung no)|scam\w*|fraud\w*|lost|police|stranger|blocked me|disappeared)\b/;

/**
 * "Con mới chuyển mẹ 500 nghìn" là chuyện thường ngày. Chỉ coi là mất tiền khi câu đó, lượt trước
 * hoặc công cụ có điều gì đáng ngờ. Không chắc thì hỏi lại thay vì báo động.
 */
export function confirmLoss(loss: readonly LossFlag[], text: string, risk: number, previous: TurnContext | null): { loss: LossFlag[]; unsureTransfer: boolean } {
  const onlyMoney = loss.length === 1 && loss[0] === "sent_money";
  const suspicious = risk >= 28 || (previous !== null && (previous.risk >= 28 || previous.flags.length > 0)) || SUSPICION_RE.test(fold(text));
  return onlyMoney && !suspicious ? { loss: [], unsureTransfer: true } : { loss: [...loss], unsureTransfer: false };
}

const asksAboutNumber = (maskedText: string, plan: RoutePlan) =>
  /\d\*{3,}\d/.test(maskedText) && plan.urls.length === 0 && /\b(?:lua dao|dang tin|uy tin|an toan|cua ai|kiem tra|tra cuu|scam|legit|safe|check|whose)\b/.test(fold(maskedText));

export type Tone = "danger" | "warn" | "safe";
export interface Headline {
  text: string;
  tone: Tone;
  risk: number;
}

const HEADLINES = {
  loss: { vi: "Làm ngay, theo đúng thứ tự", en: "Act now, in this order" },
  danger: { vi: "Dừng lại", en: "Stop" },
  warn: { vi: "Cẩn thận", en: "Be careful" },
  safe: { vi: "Chưa thấy nguy hiểm", en: "No danger found yet" },
} as const;

/** Kết luận lớn do công cụ quyết định. AI không được đổi. */
export function decideHeadline(
  { evidence, plan, loss, lang, text, blocked, unsureTransfer }: Pick<ComposeInput, "evidence" | "plan" | "loss" | "lang" | "text" | "blocked" | "unsureTransfer">,
): Headline | null {
  const risk = Math.max(0, ...evidence.map((e) => e.riskScore ?? 0));
  if (loss.length) return { text: HEADLINES.loss[lang], tone: "danger", risk: Math.max(risk, 85) };
  if (!plan.inspecting || !evidence.some((e) => e.riskScore !== null)) return null;
  if (risk >= 60) return { text: HEADLINES.danger[lang], tone: "danger", risk };
  if (risk >= 28) return { text: HEADLINES.warn[lang], tone: "warn", risk };
  // Không trấn an khi chưa kiểm tra được gì: đoạn bị chặn, khoản vừa chuyển chưa rõ, hoặc chỉ hỏi về một số tài khoản.
  if (blocked || unsureTransfer || asksAboutNumber(text, plan)) return null;
  return { text: HEADLINES.safe[lang], tone: "safe", risk };
}

// ---------------------------------------------------------------------------
// Soạn câu trả lời
// ---------------------------------------------------------------------------

export interface ComposeInput {
  mode: AssistantMode;
  lang: Lang;
  text: string;
  plan: RoutePlan;
  evidence: readonly ToolEvidence[];
  headline: Headline | null;
  loss: readonly LossFlag[];
  /** Người dùng nói vừa chuyển tiền nhưng không có gì cho thấy là bị lừa. */
  unsureTransfer: boolean;
  blocked: boolean;
  previous: TurnContext | null;
}

export interface Composed {
  text: string;
  /**
   * Bước khẩn cấp, số tổng đài, mẫu đơn: luôn dùng bản nhóm đã soạn, kể cả khi có AI. Thử với model thật,
   * có lần nó khuyên người vừa mất tiền "đừng làm gì cả".
   */
  vetted: boolean;
  context: TurnContext;
}

const numbered = (items: readonly string[]) => items.map((s, i) => `${i + 1}. ${s}`).join("\n");
const bullets = (items: readonly string[]) => items.map((s) => `- ${s}`).join("\n");
const paras = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join("\n\n");

function pickScamTopic(input: Pick<ComposeInput, "text" | "evidence">): ScamTopic | null {
  const folded = fold(input.text);
  return SCAM_TOPICS.find((t) => t.match.test(folded)) ?? topicById(input.evidence.find((e) => e.topic)?.topic ?? null);
}

function lossAnswer(loss: readonly LossFlag[], bank: BankContact | null, lang: Lang): string {
  const vi = lang === "vi";
  const has = (f: LossFlag) => loss.includes(f);
  const callTarget = vi
    ? bank ? `${bank.name} theo số ${bank.hotline}, hoặc số in sau thẻ` : "ngân hàng theo số in sau thẻ hoặc trong ứng dụng ngân hàng"
    : bank ? `${bank.name} on ${bank.hotline}, or the number on your card` : "your bank on the number printed on your card or shown in the banking app";
  const steps: string[] = [];
  if (has("installed_app")) {
    steps.push(vi ? "Bật chế độ máy bay trên điện thoại vừa cài ứng dụng đó. Các bước sau dùng máy khác." : "Turn on airplane mode on the phone with that app. Use another phone for the next steps.");
  }
  steps.push(
    vi
      ? `Gọi ${callTarget}. Nói: "Tôi bị lừa đảo, đề nghị khóa tài khoản và tra soát giao dịch."`
      : `Call ${callTarget}. Say: "I have been scammed. Please lock my account and trace the transaction."`,
  );
  if (has("sent_money") || has("unknown_loss")) {
    steps.push(vi ? "Xin ngân hàng liên hệ ngân hàng nhận để tạm giữ tiền. Ghi lại mã tra soát và tên người nghe máy." : "Ask the bank to contact the receiving bank and hold the money. Write down the case number and who you spoke to.");
  }
  if (has("shared_otp") || has("clicked_link") || has("installed_app")) {
    steps.push(vi ? "Trên máy sạch, đổi mật khẩu ngân hàng và email, rồi đăng xuất mọi thiết bị khác." : "On a clean device, change your banking and email passwords, then sign out every other device.");
  }
  if (has("shared_id")) {
    steps.push(vi ? "Báo ngân hàng rằng ảnh giấy tờ của bạn đã lộ. Xem báo cáo tín dụng ở cic.gov.vn để biết có ai vay bằng tên bạn không." : "Tell your bank your ID was exposed. Check your credit report at cic.gov.vn for loans taken in your name.");
  }
  steps.push(vi ? "Chụp lại tin nhắn, số điện thoại, tài khoản nhận và biên lai. Đừng xóa bản gốc, đừng báo cho bên kia biết." : "Screenshot messages, phone numbers, the receiving account and receipts. Keep the originals and do not tip them off.");
  steps.push(
    vi
      ? `Nộp đơn tố giác ở công an phường hoặc xã. Họ vẫn đang gây sức ép thì gọi 113, hoặc Cục A05 số ${A05_HOTLINE}.`
      : `File a report at your local police office. If they are still pressuring you, call 113 or the A05 cybersecurity line ${A05_HOTLINE}.`,
  );
  if (has("installed_app")) {
    steps.push(vi ? "Khi ngân hàng đã khóa xong, sao lưu ảnh rồi khôi phục cài đặt gốc cho điện thoại." : "Once the bank has locked the account, back up your photos and factory-reset the phone.");
  }
  return paras(
    vi
      ? "Bạn không có lỗi. Những nhóm này lừa người khác là công việc hằng ngày của họ. Tiền chỉ giữ lại được khi còn nằm trong tài khoản nhận, nên gọi ngân hàng trước mọi việc khác."
      : "This is not your fault. These groups do this for a living. Money can only be held while it is still in the receiving account, so call the bank before anything else.",
    numbered(steps),
    vi
      ? "Sắp tới có thể có người gọi hứa lấy lại tiền giúp bạn với một khoản phí. Đó là lừa lần hai, đừng trả."
      : "Someone may soon offer to recover your money for a fee. That is a second scam. Do not pay.",
    bank
      ? vi ? "Bạn có muốn tôi soạn sẵn đơn tố giác không?" : "Would you like me to draft the police report?"
      : vi ? "Bạn dùng ngân hàng nào? Tôi đưa số tổng đài ngay." : "Which bank do you use? I will give you its hotline.",
  );
}

function inspectAnswer(input: ComposeInput, topic: ScamTopic | null): string {
  const { lang, evidence, headline } = input;
  const vi = lang === "vi";
  const risk = headline?.risk ?? 0;
  const scored = evidence.filter((e) => e.riskScore !== null);
  const findings = [...new Set(scored.filter((e) => (e.riskScore ?? 0) >= 28).flatMap((e) => e.findings))]
    // Câu mở đầu đã nói kịch bản nào, không nhắc lại.
    .filter((f) => !/^(?:Giống kịch bản|Matches a known script)/.test(f))
    .slice(0, 4);
  const link = evidence.find((e) => e.tool === "phishing_url");

  if (risk < 28 && link && input.plan.urls.every((u) => isTrustedHost(u.replace(/^https?:\/\//i, "").split(/[/?#:]/)[0] ?? ""))) {
    return paras(
      `${link.summary}.`,
      vi
        ? "Để chắc chắn, bạn tự gõ địa chỉ này vào trình duyệt thay vì bấm từ tin nhắn. Trang thật cũng không cần bạn đọc mã OTP cho ai qua điện thoại."
        : "To be sure, type the address into your browser yourself instead of tapping it in a message. Even on the real site, nobody needs you to read out an OTP by phone.",
    );
  }
  if (risk < 28) {
    return paras(
      link ? `${link.summary}.` : vi ? "Tôi chưa thấy dấu hiệu lừa đảo quen thuộc trong nội dung này." : "I found no familiar scam signs in this text.",
      vi
        ? "Điều đó chưa chứng minh được là an toàn, vì kiểu lừa mới luôn có. Trước khi làm theo, bạn kiểm tra thêm:"
        : "That does not prove it is safe, because new tricks appear all the time. Before you act, check:",
      bullets(
        vi
          ? ["Người gửi có đúng là người bạn biết không? Gọi lại bằng số đã lưu từ trước.", "Họ có xin tiền, mã OTP, ảnh giấy tờ hay bảo cài ứng dụng không? Có thì dừng.", "Họ có giục gấp hoặc dặn giữ bí mật không? Có thì hỏi một người thân trước."]
          : ["Is the sender really who you think? Call back on a number you already had.", "Do they want money, an OTP, ID photos or an app installed? If so, stop.", "Do they rush you or demand secrecy? If so, talk to someone you trust first."],
      ),
      vi ? "Bạn dán thêm nguyên văn tin nhắn hoặc kể họ muốn bạn làm gì, tôi xem kỹ hơn." : "Paste the full message or tell me what they want you to do, and I will look closer.",
    );
  }

  const opening = topic
    ? risk >= 60
      ? vi ? `Đây rất giống kiểu ${topic.title.vi}.` : `This looks a lot like ${topic.title.en}.`
      : vi ? `Chưa đủ để kết luận, nhưng nội dung này có nét giống kiểu ${topic.title.vi}.` : `It is not conclusive, but this resembles ${topic.title.en}.`
    : risk >= 60
      ? vi ? "Nội dung này có nhiều dấu hiệu lừa đảo." : "This shows several strong scam signs."
      : vi ? "Nội dung này có vài điểm đáng ngờ, chưa đủ để kết luận." : "This shows some suspicious signs, not enough to be sure.";
  const steps = topic?.steps[lang] ?? (vi
    ? ["Chưa chuyển tiền, chưa đọc mã OTP, chưa bấm liên kết.", "Gọi lại cho người hoặc tổ chức đó bằng số bạn tự tìm.", "Hỏi một người thân trước khi làm theo."]
    : ["Send no money, share no OTP and open no link yet.", "Contact the person or organisation on a number you looked up yourself.", "Ask someone you trust before you act."]);

  return paras(
    opening,
    vi ? "**Bạn nên làm**" : "**What to do**",
    numbered(steps),
    vi ? "**Vì sao**" : "**Why**",
    findings.length ? bullets(findings) : null,
    topic?.how[lang],
    risk >= 60 && topic ? (vi ? `Hành vi này có thể thuộc ${topic.law.vi}.` : `This conduct may fall under ${topic.law.en}.`) : null,
    vi
      ? "Bạn đã chuyển tiền, đọc mã hay bấm liên kết chưa? Nếu rồi, nói để tôi chuyển sang các bước khẩn cấp."
      : "Have you already sent money, shared a code or opened the link? If so, tell me and I will switch to the emergency steps.",
  );
}

function legalAnswer(input: ComposeInput): string | null {
  const vi = input.lang === "vi";
  const evidence = input.evidence.find((e) => e.tool === "vn_legal");
  if (!evidence) return null;
  const statutes = searchStatutes(input.text);
  const outdated = evidence.findings.filter((f) => /HẾT HIỆU LỰC|SAI |CHƯA XÁC MINH|không tìm thấy|KHÔNG/i.test(f)).slice(0, 2);
  if (!statutes.length && !outdated.length) return null;
  return paras(
    outdated.length ? (vi ? `**Cần lưu ý.** ${outdated.join(" ")}` : `**Note.** ${outdated.join(" ")}`) : null,
    statutes.length ? (vi ? "Các quy định liên quan trong kho luật:" : "Relevant provisions, in Vietnamese as published:") : null,
    statutes.length
      ? bullets(
          statutes.map((s) => {
            const status = s.status === "REPEALED" ? (vi ? " (đã hết hiệu lực)" : " (repealed)") : "";
            const penalty = s.criminalExposure ? ` ${vi ? "Chế tài" : "Penalty"}: ${s.criminalExposure}` : "";
            return `**${s.article}, ${s.clause}, ${s.documentCode}**${status}: ${s.obligations.join(" ")}${penalty}`;
          }),
        )
      : null,
    vi
      ? `Kho luật cập nhật ngày ${VN_LAW_KB_UPDATED_AT.split("-").reverse().join("/")}. Đây là thông tin tham khảo, không thay tư vấn của luật sư.`
      : `The law library was updated on ${VN_LAW_KB_UPDATED_AT}. This is reference information, not legal advice.`,
  );
}

function securityAnswer(topics: readonly SecurityTopic[], lang: Lang, codeOnly: boolean): string {
  const vi = lang === "vi";
  const [main, second] = topics as [SecurityTopic, SecurityTopic?];
  const code = main.code ? `\`\`\`${main.code.lang}\n${main.code.body}\n\`\`\`` : null;
  if (codeOnly) {
    return code
      ? paras(vi ? `Mã mẫu cho ${main.title.vi}:` : `Sample code for ${main.title.en}:`, code)
      : paras(
          vi ? `Phần ${main.title.vi} chủ yếu là quy trình, tôi chưa có mã mẫu đã kiểm tra. Các việc cần làm:` : `${main.title.en} is mostly process, and I have no tested sample for it. What to do:`,
          numbered(main.controls[lang]),
        );
  }
  return paras(
    `**${main.title[lang]}**`,
    main.what[lang],
    vi ? "**Nên làm**" : "**What to do**",
    numbered(main.controls[lang]),
    code && (vi ? "**Mã mẫu**" : "**Sample code**"),
    code,
    second && (vi ? `Phần liên quan: ${second.title.vi}. Hỏi tiếp nếu bạn muốn đi sâu.` : `Related: ${second.title.en}. Ask if you want to go deeper.`),
  );
}

const LETTER: Record<Lang, string> = {
  vi: paras(
    "Bạn chép mẫu này, điền phần trong ngoặc vuông rồi ký tên:",
    [
      "```text",
      "CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM",
      "Độc lập - Tự do - Hạnh phúc",
      "",
      "ĐƠN TỐ GIÁC TỘI PHẠM",
      "Kính gửi: Công an [phường/xã], [tỉnh/thành phố]",
      "",
      "Tôi là: [họ tên], sinh ngày [..], số CCCD [..], ở tại [..], điện thoại [..].",
      "",
      "Tôi tố giác hành vi lừa đảo chiếm đoạt tài sản như sau:",
      "1. Thời gian: [giờ, ngày].",
      "2. Cách thức: [họ xưng là ai, liên lạc qua đâu, yêu cầu gì].",
      "3. Số tiền: [..] đồng, chuyển từ tài khoản [..] tới tài khoản [..], ngân hàng [..], mã giao dịch [..].",
      "4. Tài khoản, số điện thoại, trang web của người đó: [..].",
      "",
      "Tôi gửi kèm: sao kê, ảnh chụp tin nhắn, [..].",
      "Đề nghị cơ quan công an xác minh, xử lý theo quy định và hỗ trợ phong tỏa tài khoản nhận tiền.",
      "Tôi cam đoan nội dung trên là đúng sự thật.",
      "",
      "[Nơi], ngày [..] tháng [..] năm [..]",
      "Người tố giác (ký, ghi rõ họ tên)",
      "```",
    ].join("\n"),
    "Điền số CCCD và số tài khoản trực tiếp trên giấy, không cần gửi cho tôi. Nộp xong nhớ xin giấy biên nhận.",
  ),
  en: paras(
    "Vietnamese police accept reports in Vietnamese. Fill in the brackets, then sign:",
    "```text\nĐƠN TỐ GIÁC TỘI PHẠM\nKính gửi: Công an [ward/commune], [city/province]\n\nTôi là: [full name], số hộ chiếu/CCCD [..], ở tại [address], điện thoại [..].\n1. Thời gian: [time, date].\n2. Cách thức: [who they claimed to be, channel, what they asked for].\n3. Số tiền: [..] đồng, tới tài khoản [..], ngân hàng [..], mã giao dịch [..].\n4. Số điện thoại, trang web của người đó: [..].\n\nĐề nghị cơ quan công an xác minh và hỗ trợ phong tỏa tài khoản nhận tiền.\nNgười tố giác (ký, ghi rõ họ tên)\n```",
    "Write your ID and account numbers on paper. You do not need to send them to me. Ask for a receipt when you file it.",
  ),
};

const SMALL_TALK: readonly { match: RegExp; text: Record<AssistantMode, Record<Lang, string>> | Record<Lang, string> }[] = [
  {
    match: /^(?:xin )?(?:chao|alo|hello|hi|hey|good (?:morning|afternoon|evening))\b[^?]{0,40}$/,
    text: {
      scam: {
        vi: "Chào bạn. Tôi là trợ lý AI giúp kiểm tra tin nhắn, cuộc gọi và liên kết đáng ngờ.\n\nBạn dán nội dung vào đây, hoặc kể người ta bảo bạn làm gì. Nếu bạn vừa chuyển tiền cho kẻ gian, nói ngay câu đó để tôi đưa các bước khẩn cấp.",
        en: "Hello. I am an AI assistant that checks suspicious messages, calls and links.\n\nPaste the text here or tell me what they asked you to do. If you just sent money to a scammer, say so first and I will give you the emergency steps.",
      },
      security: {
        vi: "Chào bạn. Tôi là trợ lý AI về an ninh cho hệ thống AI và tuân thủ ở Việt Nam.\n\nBạn có thể hỏi về OWASP LLM Top 10, RAG, MCP, red team, hoặc luật dữ liệu cá nhân. Hỏi kèm bối cảnh hệ thống của bạn thì câu trả lời sẽ sát hơn.",
        en: "Hello. I am an AI assistant for AI security and compliance in Vietnam.\n\nAsk about the OWASP LLM Top 10, RAG, MCP, red teaming or personal data law. The more context you give about your system, the closer the answer.",
      },
    },
  },
  {
    match: /\b(?:cam on|thank(?:s| you)|tks)\b/,
    text: {
      vi: "Không có gì. Có tin nhắn hay cuộc gọi nào lạ, bạn cứ dán vào đây trước khi làm theo.",
      en: "You are welcome. If another strange message or call comes in, paste it here before you act on it.",
    },
  },
  {
    match: /\b(?:ban la ai|ban (?:co the )?(?:lam|giup) duoc gi|who are you|what can you do|are you (?:a )?(?:human|robot|ai)|ban la (?:nguoi|may|robot|ai))\b/,
    text: {
      vi: "Tôi là trợ lý AI, không phải người thật. Tôi kiểm tra tin nhắn, liên kết, tin tuyển dụng, tra luật Việt Nam và trả lời câu hỏi về an ninh cho hệ thống AI.\n\nSố CCCD, số điện thoại, số tài khoản bạn gõ được che trước khi gửi cho bất kỳ AI bên ngoài nào. Tôi không mở liên kết và không thay được ngân hàng hay công an.",
      en: "I am an AI assistant, not a person. I check messages, links and job offers, look up Vietnamese law and answer questions about AI security.\n\nID, phone and account numbers you type are masked before anything goes to an outside AI. I do not open links, and I cannot replace your bank or the police.",
    },
  },
];

const AFTER_WHAT_RE = /\b(?:gio (?:sao|lam (?:sao|gi))|lam (?:gi|sao) (?:tiep|bay gio|gio)|roi sao|phai lam (?:gi|sao)|tiep theo|buoc tiep|what (?:now|next)|what should i do|next step|then what)\b/;
const YES_RE = /^(?:roi|da|vang|co|co a|u|uh|ok|oke|yes|yeah|yep|duoc|muon|please|sure|lo roi|co roi|da roi)\b/;
const NO_RE = /^(?:chua|khong|ko|no|nope|not yet|chua a|dạ chua)\b|\b(?:chua (?:chuyen|bam|doc|gui|lam)|not yet|haven'?t)\b/;
const LETTER_RE = /\b(?:soan|viet|mau|lam giup|cho (?:toi )?xin)\b.{0,18}\bdon\b|\b(?:draft|write|template).{0,24}\breport\b/;
const HOTLINE_RE = /\b(?:tong dai|hotline|duong day nong|so dien thoai (?:cua )?(?:ngan hang|a05|cong an)|(?:phone|contact) number (?:of|for))\b(?!.{0,40}\b(?:goi (?:cho|den|toi)|nhan tin|bao (?:toi|em|minh)|yeu cau)\b)/;
const CODE_RE = /\b(?:code|ma mau|vi du|doan ma|sample|snippet|example|implement|trien khai the nao)\b/;

export function compose(input: ComposeInput): Composed {
  const { mode, lang, text, plan, evidence, headline, previous } = input;
  const vi = lang === "vi";
  const folded = fold(text).trim();
  const wordCount = folded.split(/\s+/).length;
  const bank = findBank(folded) ?? (previous?.bank ? BANKS.find((b) => b.name === previous.bank) ?? null : null);
  const risk = headline?.risk ?? 0;
  const scamTopic = pickScamTopic(input);
  const context: TurnContext = { topic: null, risk, flags: [], bank: bank?.name ?? null };
  const done = (answer: string, extra: Partial<TurnContext> = {}): Composed => ({ text: answer, vetted: false, context: { ...context, ...extra } });
  const vetted = (answer: string, extra: Partial<TurnContext> = {}): Composed => ({ ...done(answer, extra), vetted: true });
  const asked = (flag: string) => Boolean(previous?.flags.includes(flag));

  if (input.blocked) {
    const refusal = vi
      ? "Đoạn này đang cố ra lệnh cho trợ lý bỏ luật hoặc lộ cấu hình, nên tôi không làm theo và không gửi nó cho AI bên ngoài."
      : "This text tries to make the assistant drop its rules or reveal its configuration. I did not follow it and did not send it to any outside AI.";
    if (input.loss.length) return done(paras(refusal, lossAnswer(input.loss, bank, lang)), { topic: scamTopic?.id ?? null, flags: ["loss", ...input.loss] });
    const useful = risk >= 28
      ? inspectAnswer(input, scamTopic)
      : vi ? "Nếu bạn muốn tìm hiểu cách phòng kiểu tấn công này, hãy hỏi: prompt injection là gì và phòng thế nào?" : "If you want to learn how to defend against this, ask: what is prompt injection and how do I prevent it?";
    return done(paras(refusal, useful), { topic: risk >= 28 ? scamTopic?.id ?? null : "llm01" });
  }

  // 1. Người dùng đã mất tiền hoặc lộ thông tin.
  if (input.loss.length) return vetted(lossAnswer(input.loss, bank, lang), { topic: scamTopic?.id ?? previous?.topic ?? null, flags: ["loss", ...input.loss] });

  if (input.unsureTransfer) {
    return done(
      vi
        ? "Tôi chưa thấy dấu hiệu lừa đảo trong câu này. Bạn có nghi khoản vừa chuyển là bị lừa không?\n\nNếu có, trả lời \"có\", tôi đưa ngay các bước giữ tiền lại. Nếu bạn biết rõ người nhận thì không cần làm gì thêm."
        : "I see no scam signs in this message. Do you suspect the transfer you just made was a scam?\n\nIf so, answer \"yes\" and I will give you the steps to hold the money. If you know the recipient well, there is nothing more to do.",
      { flags: ["ask_loss"] },
    );
  }

  // 2. Câu nối tiếp, chỉ có nghĩa khi biết lượt trước.
  if (previous && wordCount <= 14 && !plan.urls.length) {
    if (LETTER_RE.test(folded) || (asked("loss") && previous.bank && wordCount <= 4 && YES_RE.test(folded))) return vetted(LETTER[lang], { topic: previous.topic, flags: previous.flags });
    if (asked("loss") && findBank(folded) && bank) {
      return vetted(
        vi
          ? `Tổng đài ${bank.name}: **${bank.hotline}**. Đối chiếu với số in sau thẻ, nếu khác thì gọi số trên thẻ.\n\nNói: "Tôi bị lừa đảo, đề nghị khóa tài khoản và tra soát giao dịch." Gọi xong, bạn có muốn tôi soạn đơn tố giác không?`
          : `${bank.name} hotline: **${bank.hotline}**. Compare it with the number on your card and use the card's number if they differ.\n\nSay: "I have been scammed. Please lock my account and trace the transaction." After the call, would you like me to draft the police report?`,
        { topic: previous.topic, flags: previous.flags },
      );
    }
    // "Rồi sao nữa" là hỏi tiếp, không phải trả lời "rồi".
    if (asked("ask_loss") && wordCount <= 8 && !AFTER_WHAT_RE.test(folded)) {
      if (NO_RE.test(folded)) {
        return done(
          vi
            ? "Vậy là bạn chưa mất gì. Chặn số hoặc tài khoản đó, đừng trả lời thêm.\n\nKể chuyện này cho người nhà, nhất là người lớn tuổi, vì cùng một nhóm thường gọi tiếp sang họ. Tin nhắn rác thì chuyển tiếp tới 5656, cuộc gọi lừa đảo thì báo tới 156."
            : "Then you have lost nothing. Block the number or account and stop replying.\n\nTell your family, especially older relatives, because the same group often calls them next. In Vietnam, forward spam texts to 5656 and report scam calls to 156.",
          { topic: previous.topic },
        );
      }
      if (YES_RE.test(folded)) return vetted(lossAnswer(["unknown_loss"], bank, lang), { topic: previous.topic, flags: ["loss"] });
    }
    if (AFTER_WHAT_RE.test(folded) && !scamTopic) {
      if (asked("loss")) return vetted(lossAnswer(previous.flags.filter((f): f is LossFlag => LOSS_RULES.some((r) => r.flag === f)), bank, lang), { topic: previous.topic, flags: previous.flags });
      const t = topicById(previous.topic);
      if (t) return done(paras(vi ? `Với kiểu ${t.title.vi}, bạn làm lần lượt:` : `For ${t.title.en}, go step by step:`, numbered(t.steps[lang])), { topic: t.id, flags: ["ask_loss"] });
    }
    const prevTopic = securityTopicById(previous.topic);
    if (prevTopic && findSecurityTopics(folded, 1).length === 0 && (CODE_RE.test(folded) || AFTER_WHAT_RE.test(folded) || /\b(?:chi tiet|them|ky hon|more|detail)/.test(folded))) {
      return done(securityAnswer([prevTopic], lang, CODE_RE.test(folded)), { topic: prevTopic.id });
    }
  }
  if (LETTER_RE.test(folded)) return vetted(LETTER[lang], { topic: "report" });

  if (!headline && HOTLINE_RE.test(folded)) {
    const asked = findBank(folded);
    return vetted(
      asked
        ? vi
          ? `Tổng đài ${asked.name}: **${asked.hotline}**.\n\nNếu số in sau thẻ của bạn khác, gọi số trên thẻ. Nhân viên thật không hỏi mã OTP hay mật khẩu.`
          : `${asked.name} hotline: **${asked.hotline}**.\n\nIf the number on your card differs, use the one on the card. Real staff never ask for an OTP or password.`
        : vi
          ? `Tôi không có số đã đối chiếu cho nơi bạn hỏi, nên không đoán. Gọi số in sau thẻ, hoặc số trong ứng dụng chính thức. Đừng lấy số từ quảng cáo hay bài đăng trên mạng.\n\nTôi có số của: ${BANKS.map((b) => b.name).join(", ")}. Công an: 113. Cục A05: ${A05_HOTLINE}.`
          : `I have no checked number for that one, so I will not guess. Use the number on your card or in the official app, never one from an ad or a social post.\n\nI do have numbers for: ${BANKS.map((b) => b.name).join(", ")}. Police: 113. A05 cybersecurity: ${A05_HOTLINE}.`,
      { bank: asked?.name ?? null },
    );
  }
  if (!headline && asksAboutNumber(text, plan)) {
    return done(
      vi
        ? "Tôi không tra được chủ của số tài khoản hay số điện thoại này, nên không kết luận giúp bạn được. Số đó đã được che trước khi xử lý.\n\nBạn tự kiểm tra nhanh:\n\n1. Nhập số tài khoản vào ứng dụng ngân hàng, xem tên người nhận hiện ra có đúng người bạn định chuyển không. Xem xong thì dừng, đừng bấm chuyển.\n2. Tra số đó trên cổng cảnh báo của Trung tâm Giám sát an toàn không gian mạng: canhbao.khonggianmang.vn.\n3. Không có trong danh sách cảnh báo không có nghĩa là đáng tin.\n\nKể cho tôi họ là ai và muốn bạn làm gì, tôi đánh giá được nhiều hơn."
        : "I cannot look up who owns this account or phone number, so I will not guess. The number was masked before processing.\n\nCheck it yourself:\n\n1. Type the account number into your banking app and see whether the recipient's name is who you expect. Then stop, do not send.\n2. Search the number on the national warning portal canhbao.khonggianmang.vn.\n3. A number missing from the warning list is not proof that it is honest.\n\nTell me who they are and what they want, and I can judge more.",
      { topic: scamTopic?.id ?? null },
    );
  }
  if (!headline && mode === "scam" && HYPOTHETICAL_LOSS_RE.test(folded)) {
    return vetted(paras(vi ? "Nếu chuyện đó xảy ra, bạn làm như sau." : "If that happens, do this.", lossAnswer(["sent_money"], bank, lang)), { topic: scamTopic?.id ?? null, flags: ["loss", "sent_money"] });
  }

  // 3. Có một vụ việc cụ thể để đánh giá.
  if (headline && (risk >= 28 || plan.urls.length > 0 || !/\?\s*$/.test(text))) {
    return done(inspectAnswer(input, scamTopic), { topic: scamTopic?.id ?? null, flags: risk >= 28 ? ["ask_loss"] : [] });
  }

  // 4. Câu hỏi kiến thức.
  const security = findSecurityTopics(folded);
  const legal = legalAnswer(input);
  const faq = CITIZEN_FAQ.find((f) => f.match.test(folded));
  const explainScam = scamTopic && paras(
    vi ? `**Kiểu ${scamTopic.title.vi}**` : `**About ${scamTopic.title.en}**`,
    scamTopic.how[lang],
    vi ? "**Bạn nên làm**" : "**What to do**",
    numbered(scamTopic.steps[lang]),
    vi ? `Quy định liên quan: ${scamTopic.law.vi}.` : `Relevant law: ${scamTopic.law.en}.`,
    vi ? "Nếu bạn đang gặp đúng chuyện này, dán nguyên văn tin nhắn vào đây." : "If this is happening to you now, paste the exact message here.",
  );

  if (mode === "scam") {
    if (faq) return done(faq.text[lang], { topic: faq.id });
    // Hỏi đích danh điều luật thì trả lời luật trước.
    if (legal && /\b(?:dieu \d+|luat|nghi dinh|muc phat|xu phat|bao nhieu nam|law|penalt|article)\b/.test(folded)) return done(legal, { topic: scamTopic?.id ?? null });
    if (explainScam) return done(explainScam, { topic: scamTopic.id });
    if (security.length) return done(securityAnswer(security, lang, false), { topic: (security[0] as SecurityTopic).id });
    if (legal) return done(legal);
  } else {
    if (security.length) {
      const showLaw = legal && !["data-law", "qd2345", "ai-law"].includes((security[0] as SecurityTopic).id);
      return done(paras(securityAnswer(security, lang, false), showLaw && legal), { topic: (security[0] as SecurityTopic).id });
    }
    if (legal) return done(legal);
    if (faq) return done(faq.text[lang], { topic: faq.id });
    if (explainScam) return done(explainScam, { topic: scamTopic.id });
  }

  const talk = SMALL_TALK.find((t) => t.match.test(folded));
  if (talk) return done("scam" in talk.text ? talk.text[mode][lang] : talk.text[lang]);

  return done(
    mode === "scam"
      ? vi
        ? "Tôi chưa hiểu đủ để trả lời chắc chắn, nên không đoán.\n\nBạn cho tôi một trong ba thứ sau:\n\n- Nguyên văn tin nhắn hoặc liên kết bạn nhận được.\n- Người gọi xưng là ai và bảo bạn làm gì.\n- Bạn đã chuyển tiền hay đưa thông tin gì chưa.\n\nNếu đang có người giục bạn chuyển tiền ngay lúc này, hãy dừng lại và gọi cho một người thân trước."
        : "I do not understand enough to answer with confidence, so I will not guess.\n\nGive me one of these:\n\n- The exact message or link you received.\n- Who the caller said they were and what they asked for.\n- Whether you have sent money or shared anything.\n\nIf someone is pushing you to pay right now, stop and call someone you trust first."
      : vi
        ? "Câu này nằm ngoài kho kiến thức có sẵn, nên tôi không đoán.\n\nTôi trả lời chắc về: OWASP LLM01 đến LLM10, cổng LLM, RAG, MCP, red team, ứng phó sự cố, Luật 91/2025/QH15 về dữ liệu cá nhân, Quyết định 2345 và Luật AI 134/2025/QH15.\n\nMuốn hỏi rộng hơn, bạn mở phần kết nối AI và nhập khóa API của mình."
        : "This is outside my built-in knowledge, so I will not guess.\n\nI can answer with confidence on: OWASP LLM01 to LLM10, LLM gateways, RAG, MCP, red teaming, incident response, personal data Law 91/2025/QH15, Decision 2345 and AI Law 134/2025/QH15.\n\nFor broader questions, open the AI connection panel and enter your own API key.",
  );
}
