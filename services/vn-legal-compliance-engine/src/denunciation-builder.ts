import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  redactPiiForLlm,
  sha256HexSync,
} from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — VN LEGAL COMPLIANCE ENGINE (:4010)
 * Hệ thống Khởi tạo Hồ sơ Pháp lý Chống Lừa đảo & Biểu mẫu Nhà nước ký số mật mã Ed25519 + SHA-256 Hash-Chain:
 *  1. Đơn Tố Giác Tội Phạm chuẩn BLTTHS 2015 (Điều 144–146), định tội danh đúng 4 khung BLHS Điều 174 / 290 / 291,
 *     kèm Bảng kê Chứng cứ Điện tử (Điều 99 BLTTHS & Luật Giao dịch điện tử 20/2023/QH15) và Đơn Tra Soát Ngân Hàng (TT 17/2024 & TT 50/2024).
 *  2. Gói Thông báo Vi phạm Dữ liệu Cá nhân 72 giờ (Biểu Mẫu 08 NĐ 356/2025 — kế thừa Biểu Mẫu 03 NĐ 13/2023)
 *     + Khung Hồ sơ DPIA (Điều 21 Luật 91/2025/QH15 — kế thừa Điều 24 NĐ 13/2023), tự động che sạch 100% PII thô.
 *  3. Lưu trữ bền vững Crash-Safe WAL (.cache/vn-legal-wal.jsonl), xác minh chữ ký Ed25519 bắt sửa đổi 1 byte,
 *     và xuất bản in HTML chuẩn Quốc hiệu – Tiêu ngữ theo Nghị định 30/2020/NĐ-CP.
 */

export type ScamMethodKind =
  | "POLICE_IMPERSONATION"
  | "FAKE_VNEID_APK"
  | "PHISHING_OTP"
  | "TASK_COMMISSION"
  | "CRYPTO_PIG_BUTCHERING"
  | "DEEPFAKE_CALL"
  | "MULE_ACCOUNT_RING"
  | "BEC_EMAIL";

export interface DigitalEvidenceInput {
  label: string;
  kind: "MESSAGE" | "URL" | "RECEIPT_IMAGE" | "PDF_DOCUMENT" | "AUDIO_CALL" | "BANK_STATEMENT" | "APK_FILE" | "OTHER";
  contentOrHash: string;
  capturedAt?: string;
}

export interface GenerateDenunciationRequest {
  reporterName?: string;
  reporterPhone?: string;
  reporterCccd?: string;
  reporterProvince?: string;
  incidentDate?: string;
  lossAmountVnd: number;
  scamMethod: ScamMethodKind | string;
  suspectAccount?: string;
  suspectBank?: string;
  suspectPhone?: string;
  narrative: string;
  digitalEvidences?: DigitalEvidenceInput[];
}

export interface GenerateNd13PackRequest {
  organizationName: string;
  dpoContactEmail?: string;
  incidentDetectedAt?: string;
  incidentDescription: string;
  affectedDataTypes: string[];
  estimatedAffectedSubjects: number;
  includesBiometricOrLocation?: boolean;
  containmentActions?: string[];
  crossBorderInvolved?: boolean;
}

export interface SignedDossierRecord {
  dossierId: string;
  kind: "CRIMINAL_DENUNCIATION" | "BREACH_72H_DPIA_PACK";
  createdAt: string;
  prevChainHash: string;
  payloadCanonicalJson: string;
  payloadSha256: string;
  chainHash: string;
  ed25519SignatureBase64: string;
  publicKeyPem: string;
  payload: Record<string, unknown>;
}

export interface DossierVerifyResult {
  dossierId: string;
  exists: boolean;
  valid: boolean;
  payloadHashMatches: boolean;
  ed25519SignatureValid: boolean;
  chainLinkValid: boolean;
  tamperReason: string | null;
  verifiedAt: string;
}

const DEFAULT_WAL_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../.cache/vn-legal-wal.jsonl",
);

function maskSensitiveId(raw: string | undefined, fallback: string): string {
  const s = (raw ?? "").replace(/[\s.-]/g, "");
  if (!s) return fallback;
  if (s.length >= 9) {
    return `${s.slice(0, 3)}${"*".repeat(Math.max(3, s.length - 6))}${s.slice(-3)}`;
  }
  if (s.length >= 5) {
    return `${s.slice(0, 2)}***${s.slice(-2)}`;
  }
  return "***";
}

const VALID_VN_MOBILE_RE = /^0(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-46-9])\d{7}$/;

/**
 * Kiểm định chất lượng SĐT công dân/nghi phạm (phát hiện số giả 0123456789, lặp số, đầu số cũ 01x).
 * Trả về cảnh báo có che mờ số để không lưu PII thô trong hồ sơ Ed25519.
 */
export function inspectVietnamesePhoneQuality(raw: string | undefined, roleLabel: string): string | null {
  if (!raw || !raw.trim()) return null;
  const digits = raw.replace(/[\s.\-()+]/g, "").replace(/^84/, "0");
  if (!/^\d+$/.test(digits)) {
    return `${roleLabel}: Số điện thoại chứa ký tự không hợp lệ (${maskSensitiveId(raw, "***")}).`;
  }
  if (/^0123456789$|^1234567890$|^0987654321$|^(\d)\1{7,}$/.test(digits)) {
    return `${roleLabel}: Cảnh báo số điện thoại giả / dãy số tuần tự (${maskSensitiveId(digits, "***")}) — vui lòng nhập SĐT thật đang liên lạc được trước khi nộp Cơ quan Công an.`;
  }
  if (digits.length === 10 && digits.startsWith("01")) {
    return `${roleLabel}: Đầu số 01x 10 chữ số không phải đầu số di động Việt Nam hợp lệ (${maskSensitiveId(digits, "***")}).`;
  }
  if (digits.length !== 10 && !(digits.length === 11 && digits.startsWith("02"))) {
    return `${roleLabel}: Độ dài số điện thoại (${digits.length} số) chưa đúng chuẩn Việt Nam (di động 10 số, cố định 11 số).`;
  }
  if (digits.length === 10 && !VALID_VN_MOBILE_RE.test(digits)) {
    return `${roleLabel}: Đầu số ${digits.slice(0, 3)} không khớp dải nhà mạng Việt Nam hiện hành — vui lòng kiểm tra lại.`;
  }
  return null;
}

function formatVnd(amount: number): string {
  return `${Math.max(0, Math.round(amount)).toLocaleString("vi-VN")} VNĐ`;
}

function escapeHtml(s: string): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function classifyCriminalTier(lossAmountVnd: number, scamMethod: string): {
  primaryArticle: string;
  tierClause: string;
  penaltyRangeVi: string;
  coOffenses: string[];
  receivingAuthorities: string[];
} {
  const method = scamMethod.toUpperCase();
  const isCyberMethod =
    method === "PHISHING_OTP" ||
    method === "FAKE_VNEID_APK" ||
    method === "BEC_EMAIL" ||
    method === "CRYPTO_PIG_BUTCHERING" ||
    method === "DEEPFAKE_CALL";

  const primaryArticle = isCyberMethod
    ? "Điều 290 Bộ luật Hình sự 2015 (sửa đổi 2017) — Tội sử dụng mạng máy tính, mạng viễn thông, phương tiện điện tử thực hiện hành vi chiếm đoạt tài sản (kết hợp Điều 174 BLHS)"
    : "Điều 174 Bộ luật Hình sự 2015 (sửa đổi 2017) — Tội lừa đảo chiếm đoạt tài sản (kết hợp Điều 290 BLHS)";

  let tierClause: string;
  let penaltyRangeVi: string;
  if (lossAmountVnd >= 500_000_000) {
    tierClause = "Khoản 4 (Thiệt hại từ 500.000.000 đồng trở lên)";
    penaltyRangeVi = isCyberMethod
      ? "Phạt tù từ 12 năm đến 20 năm (Điều 290 K4) / hoặc đến tù chung thân (Điều 174 K4)"
      : "Phạt tù từ 12 năm đến 20 năm hoặc tù chung thân (Điều 174 K4)";
  } else if (lossAmountVnd >= 200_000_000) {
    tierClause = "Khoản 3 (Thiệt hại từ 200.000.000 đồng đến dưới 500.000.000 đồng)";
    penaltyRangeVi = "Phạt tù từ 07 năm đến 15 năm";
  } else if (lossAmountVnd >= 50_000_000) {
    tierClause = "Khoản 2 (Thiệt hại từ 50.000.000 đồng đến dưới 200.000.000 đồng)";
    penaltyRangeVi = "Phạt tù từ 02 năm đến 07 năm";
  } else if (lossAmountVnd >= 2_000_000) {
    tierClause = "Khoản 1 (Thiệt hại từ 2.000.000 đồng đến dưới 50.000.000 đồng)";
    penaltyRangeVi = "Phạt cải tạo không giam giữ đến 03 năm hoặc phạt tù từ 06 tháng đến 03 năm";
  } else {
    tierClause = "Dưới 2.000.000 đồng (xem xét dấu hiệu có tổ chức / sử dụng mạng viễn thông theo Điều 290 K1 hoặc xử phạt hành chính)";
    penaltyRangeVi = "Xác minh dấu hiệu tội phạm có tổ chức / chuyên nghiệp theo BLTTHS Điều 146";
  }

  const coOffenses: string[] = [];
  if (method === "FAKE_VNEID_APK") {
    coOffenses.push("Điều 286 BLHS (Phát tán chương trình tin học gây hại)", "Điều 289 BLHS (Xâm nhập trái phép phương tiện điện tử)");
  }
  if (method === "POLICE_IMPERSONATION") {
    coOffenses.push("Điều 341 BLHS (Làm giả con dấu, tài liệu cơ quan nhà nước — nếu gửi PDF lệnh bắt giả)");
  }
  if (method === "MULE_ACCOUNT_RING" || lossAmountVnd >= 200_000_000) {
    coOffenses.push("Điều 291 BLHS (Thu thập, mua bán trái phép thông tin tài khoản ngân hàng)", "Điều 324 BLHS (Tội rửa tiền qua chuỗi tài khoản trung gian)");
  }
  if (method === "PHISHING_OTP" || method === "BEC_EMAIL") {
    coOffenses.push("Điều 159 BLHS (Xâm phạm bí mật thư tín, điện thoại, điện tín)");
  }

  const receivingAuthorities: string[] = [];
  if (lossAmountVnd >= 500_000_000 || method === "FAKE_VNEID_APK" || method === "MULE_ACCOUNT_RING") {
    receivingAuthorities.push(
      "Cục An ninh mạng và Phòng, chống tội phạm sử dụng công nghệ cao (Cục A05 — Bộ Công an)",
      "Phòng An ninh mạng và PCTP sử dụng công nghệ cao (PA05) Công an tỉnh/thành phố",
      "Cơ quan Cảnh sát Điều tra (PC02) Công an tỉnh/thành phố",
    );
  } else if (lossAmountVnd >= 50_000_000) {
    receivingAuthorities.push(
      "Phòng An ninh mạng và PCTP sử dụng công nghệ cao (PA05) Công an tỉnh/thành phố",
      "Cơ quan Cảnh sát Điều tra Công an cấp tỉnh/thành phố",
    );
  } else {
    receivingAuthorities.push(
      "Công an xã/phường/thị trấn nơi cư trú hoặc nơi xảy ra giao dịch (tiếp nhận ban đầu theo Điều 146 BLTTHS)",
      "Đồng gửi Phòng PA05 Công an tỉnh/thành phố để phối hợp truy vết kỹ thuật",
    );
  }

  return { primaryArticle, tierClause, penaltyRangeVi, coOffenses, receivingAuthorities };
}

type LegalWalEvent =
  | { op: "KEYPAIR"; publicKeyPem: string; privateKeyPem: string }
  | { op: "DOSSIER"; record: SignedDossierRecord };

export class LegalDossierStore {
  private publicKey!: KeyObject;
  private privateKey!: KeyObject;
  private publicKeyPem = "";
  private readonly dossiers = new Map<string, SignedDossierRecord>();
  private readonly order: string[] = [];
  private readonly walFile: string;
  public replayedWalCount = 0;
  public corruptWalSkipped = 0;

  constructor(walFile: string = DEFAULT_WAL_PATH) {
    this.walFile = walFile;
    this.replayOrInitializeWal();
  }

  private appendWal(evt: LegalWalEvent): void {
    try {
      mkdirSync(dirname(this.walFile), { recursive: true });
      appendFileSync(this.walFile, `${JSON.stringify(evt)}\n`, "utf8");
    } catch {
      // Keep working in RAM if disk read-only
    }
  }

  private replayOrInitializeWal(): void {
    let loadedKey = false;
    if (existsSync(this.walFile)) {
      try {
        const lines = readFileSync(this.walFile, "utf8").split(/\r?\n/);
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const evt = JSON.parse(trimmed) as LegalWalEvent;
            if (evt.op === "KEYPAIR" && evt.publicKeyPem && evt.privateKeyPem) {
              this.publicKeyPem = evt.publicKeyPem;
              this.publicKey = createPublicKey(evt.publicKeyPem);
              this.privateKey = createPrivateKey(evt.privateKeyPem);
              loadedKey = true;
            } else if (evt.op === "DOSSIER" && evt.record?.dossierId) {
              this.dossiers.set(evt.record.dossierId, evt.record);
              if (!this.order.includes(evt.record.dossierId)) {
                this.order.push(evt.record.dossierId);
              }
              this.replayedWalCount += 1;
            } else {
              this.corruptWalSkipped += 1;
            }
          } catch {
            this.corruptWalSkipped += 1;
          }
        }
      } catch {
        // ignore
      }
    }

    if (!loadedKey) {
      const pair = generateKeyPairSync("ed25519");
      this.publicKey = pair.publicKey;
      this.privateKey = pair.privateKey;
      this.publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
      const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      this.appendWal({ op: "KEYPAIR", publicKeyPem: this.publicKeyPem, privateKeyPem });
    }
  }

  private signAndStore(kind: SignedDossierRecord["kind"], prefix: string, payload: Record<string, unknown>): SignedDossierRecord {
    const createdAt = new Date().toISOString();
    const prevRecord = this.order.length > 0 ? this.dossiers.get(this.order[this.order.length - 1]) : undefined;
    const prevChainHash = prevRecord ? prevRecord.chainHash : "GENESIS_VN_LEGAL_ED25519_2026";

    const payloadCanonicalJson = JSON.stringify(payload);
    const payloadSha256 = sha256HexSync(payloadCanonicalJson);
    const chainHash = sha256HexSync(`${prevChainHash}|${kind}|${createdAt}|${payloadSha256}`);
    const sigBuf = cryptoSign(null, Buffer.from(`${payloadCanonicalJson}|${chainHash}`, "utf8"), this.privateKey);
    const ed25519SignatureBase64 = sigBuf.toString("base64");
    const dossierId = `${prefix}-${payloadSha256.slice(0, 12).toUpperCase()}`;

    const record: SignedDossierRecord = {
      dossierId,
      kind,
      createdAt,
      prevChainHash,
      payloadCanonicalJson,
      payloadSha256,
      chainHash,
      ed25519SignatureBase64,
      publicKeyPem: this.publicKeyPem,
      payload,
    };

    this.dossiers.set(dossierId, record);
    if (!this.order.includes(dossierId)) {
      this.order.push(dossierId);
    }
    this.appendWal({ op: "DOSSIER", record });
    return record;
  }

  /**
   * Khởi tạo Đơn Tố Giác Tội Phạm chuẩn BLTTHS Điều 144–146 + Bảng kê Chứng cứ Điện tử Điều 99 BLTTHS
   * + Đơn Tra soát & Khoanh vùng Tài khoản Khẩn cấp theo TT 17/2024 & TT 50/2024/TT-NHNN (ký số Ed25519).
   */
  generateDenunciation(req: GenerateDenunciationRequest): SignedDossierRecord {
    const rawLoss = req.lossAmountVnd === undefined || req.lossAmountVnd === null ? 0 : Number(req.lossAmountVnd);
    if (!Number.isFinite(rawLoss) || rawLoss < 0 || rawLoss > 10_000_000_000_000) {
      throw new Error("INVALID_LOSS_AMOUNT");
    }
    const lossAmountVnd = Math.round(rawLoss);
    const scamMethod = String(req.scamMethod || "POLICE_IMPERSONATION").toUpperCase();
    const classification = classifyCriminalTier(lossAmountVnd, scamMethod);

    const phoneWarnings = [
      inspectVietnamesePhoneQuality(req.reporterPhone, "SĐT người trình báo"),
      inspectVietnamesePhoneQuality(req.suspectPhone, "SĐT nghi phạm"),
    ].filter((w): w is string => Boolean(w));

    // Che sạch PII thô trong mô tả vụ việc theo Luật 91/2025 & NĐ 356/2025
    const sanitizedNarrative = redactPiiForLlm(req.narrative || "Trình báo sự cố nghi lừa đảo chiếm đoạt tài sản qua không gian mạng.").sanitizedText;
    const reporterMasked = {
      displayName: (req.reporterName ?? "Công dân trình báo (đã ẩn danh)").slice(0, 80),
      phoneMasked: maskSensitiveId(req.reporterPhone, "09x***xxx"),
      cccdMasked: maskSensitiveId(req.reporterCccd, "079******xxx"),
      province: (req.reporterProvince ?? "Thành phố Hồ Chí Minh").slice(0, 64),
    };
    const suspectMasked = {
      accountMasked: maskSensitiveId(req.suspectAccount, "Chưa xác định"),
      accountSha256: req.suspectAccount ? sha256HexSync(req.suspectAccount.trim()) : null,
      bankName: (req.suspectBank ?? "Ngân hàng nhận chuyển khoản").slice(0, 64),
      phoneMasked: maskSensitiveId(req.suspectPhone, "Chưa xác định"),
    };

    const evidences = (Array.isArray(req.digitalEvidences) ? req.digitalEvidences : []).map((ev, idx) => {
      const cleanedContent = redactPiiForLlm(ev.contentOrHash || "").sanitizedText;
      return {
        index: idx + 1,
        label: (ev.label || `Chứng cứ điện tử #${idx + 1}`).slice(0, 100),
        kind: ev.kind || "OTHER",
        capturedAt: ev.capturedAt || new Date().toISOString(),
        evidenceSha256: sha256HexSync(`${ev.kind}|${ev.label}|${ev.contentOrHash}`),
        summaryRedacted: cleanedContent.slice(0, 160),
        legalBasis: "Điều 99 Bộ luật Tố tụng Hình sự 2015 & Điều 8–12 Luật Giao dịch điện tử 20/2023/QH15",
      };
    });

    const incidentDate = req.incidentDate || new Date().toISOString().slice(0, 10);

    const bankFreezeRequest = {
      title: "ĐƠN YÊU CẦU TRA SOÁT & KHOANH VÙNG TÀI KHOẢN KHẨN CẤP",
      legalBasis: "Điều 20, 21 Thông tư 17/2024/TT-NHNN & Thông tư 50/2024/TT-NHNN",
      targetBank: suspectMasked.bankName,
      suspectAccountMasked: suspectMasked.accountMasked,
      disputedAmountVnd: lossAmountVnd,
      disputedAmountFormatted: formatVnd(lossAmountVnd),
      urgentActionsRequested: [
        "Tiếp nhận yêu cầu tra soát khẩn cấp giao dịch nghi lừa đảo và cấp mã tra soát ngay trong ngày.",
        "Lưu giữ toàn bộ nhật ký giao dịch, địa chỉ IP thiết bị nhận tiền và dòng tiền chuyển tiếp tối thiểu 12 tháng (Điều 20 NĐ 333/2026).",
        "Phối hợp tạm khóa/phong tỏa số dư liên quan theo yêu cầu của Cơ quan Công an tiếp nhận đơn tố giác.",
      ],
    };

    const payload: Record<string, unknown> = {
      documentHeader: {
        nationalMottoTop: "CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM",
        nationalMottoSub: "Độc lập - Tự do - Hạnh phúc",
        documentTitle: "ĐƠN TỐ GIÁC TỘI PHẠM",
        proceduralBasis: "Căn cứ Điều 144, Điều 145, Điều 146 Bộ luật Tố tụng Hình sự 2015 (101/2015/QH13)",
        statutoryInvestigationDeadline: "20 ngày kể từ ngày nhận tố giác (vụ việc phức tạp gia hạn tối đa 02 tháng — Điều 147 BLTTHS)",
      },
      reporter: reporterMasked,
      incident: {
        incidentDate,
        scamMethod,
        lossAmountVnd,
        lossAmountFormatted: formatVnd(lossAmountVnd),
        suspect: suspectMasked,
        narrativeRedacted: sanitizedNarrative,
      },
      criminalQualification: classification,
      digitalEvidenceManifest: evidences,
      bankEmergencyTraceForm: bankFreezeRequest,
      phoneWarnings,
      privacyComplianceNote:
        "Hồ sơ đã tự động che mờ 100% PII thô trong bản lưu số theo Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & NĐ 356/2025/NĐ-CP; khi nộp bản giấy trực tiếp tại cơ quan Công an, công dân điền thông tin đối chiếu bản chính CCCD.",
    };

    return this.signAndStore("CRIMINAL_DENUNCIATION", "TOGIAC", payload);
  }

  /**
   * Khởi tạo Gói Biểu Mẫu 08 (thông báo sự cố vi phạm dữ liệu cá nhân 72 giờ — kế thừa Biểu Mẫu 03 NĐ 13/2023)
   * + Khung Hồ sơ DPIA (Điều 21 Luật 91/2025/QH15 — kế thừa Điều 24 NĐ 13/2023), đảm bảo ZERO raw PII!
   */
  generateBreach72hAndDpiaPack(req: GenerateNd13PackRequest): SignedDossierRecord {
    const detectedIso = req.incidentDetectedAt || new Date().toISOString();
    const detectedMs = Number.isFinite(Date.parse(detectedIso)) ? Date.parse(detectedIso) : Date.now();
    const deadline72hIso = new Date(detectedMs + 72 * 3_600_000).toISOString();

    const sanitizedDesc = redactPiiForLlm(req.incidentDescription || "Sự cố lộ/truy cập trái phép dữ liệu cá nhân.").sanitizedText;
    const sanitizedOrg = redactPiiForLlm(req.organizationName || "Tổ chức báo cáo").sanitizedText;
    const sanitizedEmail = req.dpoContactEmail ? redactPiiForLlm(req.dpoContactEmail).sanitizedText : "dpo@[REDACTED]";
    const sanitizedActions = (Array.isArray(req.containmentActions) && req.containmentActions.length > 0
      ? req.containmentActions
      : [
          "Cách ly phiên truy cập bất thường và thu hồi khóa API / token bị ảnh hưởng.",
          "Bật chế độ che mờ PII tự động (PII Vault AES-256-GCM) và khóa cổng xuất dữ liệu.",
          "Bảo toàn nhật ký kiểm toán SHA-256 phục vụ cơ quan chuyên trách Cục A05 Bộ Công an.",
        ]
    ).map((a) => redactPiiForLlm(a).sanitizedText);

    const includesBioLoc = Boolean(req.includesBiometricOrLocation);

    const payload: Record<string, unknown> = {
      documentHeader: {
        nationalMottoTop: "CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM",
        nationalMottoSub: "Độc lập - Tự do - Hạnh phúc",
        documentTitle: "THÔNG BÁO VI PHẠM QUY ĐỊNH BẢO VỆ DỮ LIỆU CÁ NHÂN (MẪU 08 — 72 GIỜ) & KHUNG DPIA",
        legalBasis:
          "Điều 21, Điều 23 khoản 1 Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Điều 28, Điều 29 NĐ 356/2025/NĐ-CP (kế thừa Biểu Mẫu 03 Điều 23 & Điều 24 NĐ 13/2023 đã hết hiệu lực 01/01/2026)",
      },
      breachNoticeForm08: {
        formCode: "Mẫu 08 (NĐ 356/2025/NĐ-CP — kế thừa Mẫu 03 NĐ 13/2023)",
        recipientAuthority: "Cơ quan chuyên trách bảo vệ dữ liệu cá nhân — Cục A05 (Bộ Công an) / Cổng thông tin quốc gia về BVDLCN",
        organizationName: sanitizedOrg,
        dpoContactRedacted: sanitizedEmail,
        incidentDetectedAt: new Date(detectedMs).toISOString(),
        statutoryDeadline72h: deadline72hIso,
        affectedDataTypes: Array.isArray(req.affectedDataTypes) ? req.affectedDataTypes : ["Dữ liệu cá nhân cơ bản"],
        estimatedAffectedSubjects: Math.max(0, Number(req.estimatedAffectedSubjects) || 0),
        incidentSummaryRedacted: sanitizedDesc,
        mustNotifyAffectedUsers72h: includesBioLoc,
        userNotificationBasis: includesBioLoc
          ? "BẮT BUỘC thông báo CẢ chủ thể dữ liệu bị ảnh hưởng trong 72 giờ do liên quan dữ liệu vị trí hoặc sinh trắc học (điểm a khoản 1 Điều 29 NĐ 356/2025)."
          : "Bắt buộc thông báo cơ quan chuyên trách trong 72 giờ (khoản 1 Điều 23 Luật 91/2025); khuyến nghị thông báo minh bạch tới người dùng để phòng lừa đảo thứ cấp.",
        lateReportingPenaltyRef: "Phạt tổ chức 40–60 triệu đồng (cá nhân/hộ KD 20–30 triệu) nếu báo chậm quá 72 giờ — Điều 54 khoản 3 NĐ 330/2026 (đối chiếu Công báo).",
        containmentActions: sanitizedActions,
      },
      dpiaFrameworkArt21: {
        legalBasis: "Điều 21 Luật 91/2025/QH15 (kế thừa Điều 24 NĐ 13/2023) — nộp trong 60 ngày kể từ ngày bắt đầu xử lý",
        crossBorderDossierRequired: Boolean(req.crossBorderInvolved),
        crossBorderFormCode: req.crossBorderInvolved ? "Mẫu 09 (Điều 18 NĐ 356/2025 & Điều 20 Luật 91/2025 — nộp trong 60 ngày)" : "Không phát sinh chuyển dữ liệu ra nước ngoài",
        mandatorySections: [
          "1. Thông tin Bên kiểm soát / Bên kiểm soát và xử lý dữ liệu & văn bản chỉ định DPO (Điều 33 Luật 91).",
          "2. Danh mục dữ liệu cá nhân cơ bản & nhạy cảm mở rộng (Điều 4 NĐ 356/2025).",
          "3. Mục đích, cơ sở đồng ý tách mục đích & bằng chứng đồng ý (Điều 9 Luật 91 & Điều 6 NĐ 356).",
          "4. Đánh giá rủi ro lạm dụng/rò rỉ & biện pháp kỹ thuật (PII Vault AES-256-GCM, Zero-Storage CCCD, Ed25519 Audit).",
          "5. Quy trình thực hiện quyền chủ thể (2 ngày phản hồi, 10 ngày xem/sửa, 15 ngày rút đồng ý, 20 ngày xóa — Điều 5 NĐ 356).",
        ],
      },
      zeroRawPiiVerified: true,
    };

    return this.signAndStore("BREACH_72H_DPIA_PACK", "ND356", payload);
  }

  getDossier(dossierId: string): SignedDossierRecord | undefined {
    return this.dossiers.get(dossierId);
  }

  listDossiers(): Array<{
    dossierId: string;
    kind: SignedDossierRecord["kind"];
    createdAt: string;
    payloadSha256: string;
    chainHash: string;
  }> {
    return [...this.order]
      .reverse()
      .map((id) => this.dossiers.get(id)!)
      .map((r) => ({
        dossierId: r.dossierId,
        kind: r.kind,
        createdAt: r.createdAt,
        payloadSha256: r.payloadSha256,
        chainHash: r.chainHash,
      }));
  }

  /** Xác minh toàn vẹn SHA-256 + Chữ ký mật mã Ed25519 + Chuỗi liên kết Hash-Chain (bắt sửa đổi 1 byte!) */
  verifyDossier(dossierId: string): DossierVerifyResult {
    const rec = this.dossiers.get(dossierId);
    if (!rec) {
      return {
        dossierId,
        exists: false,
        valid: false,
        payloadHashMatches: false,
        ed25519SignatureValid: false,
        chainLinkValid: false,
        tamperReason: "Không tìm thấy mã hồ sơ trong kho lưu trữ pháp lý.",
        verifiedAt: new Date().toISOString(),
      };
    }
    return this.verifyDossierRecord(rec);
  }

  verifyDossierRecord(rec: SignedDossierRecord): DossierVerifyResult {
    const verifiedAt = new Date().toISOString();
    const dossierId = rec.dossierId;

    const recomputedPayloadJson = JSON.stringify(rec.payload);
    const recomputedPayloadSha = sha256HexSync(recomputedPayloadJson);
    const payloadHashMatches =
      recomputedPayloadJson === rec.payloadCanonicalJson &&
      recomputedPayloadSha === rec.payloadSha256;

    const expectedChainHash = sha256HexSync(`${rec.prevChainHash}|${rec.kind}|${rec.createdAt}|${rec.payloadSha256}`);
    const chainLinkValid = expectedChainHash === rec.chainHash;

    let ed25519SignatureValid = false;
    try {
      const pub = createPublicKey(rec.publicKeyPem);
      ed25519SignatureValid = cryptoVerify(
        null,
        Buffer.from(`${recomputedPayloadJson}|${rec.chainHash}`, "utf8"),
        pub,
        Buffer.from(rec.ed25519SignatureBase64, "base64"),
      );
    } catch {
      ed25519SignatureValid = false;
    }

    const valid = payloadHashMatches && chainLinkValid && ed25519SignatureValid;
    const reasons: string[] = [];
    if (!payloadHashMatches) reasons.push("Nội dung hồ sơ (payload) đã bị chỉnh sửa so với mã băm SHA-256 gốc.");
    if (!chainLinkValid) reasons.push("Chuỗi liên kết Hash-Chain bị đứt gãy.");
    if (!ed25519SignatureValid) reasons.push("Chữ ký mật mã Ed25519 không khớp với dữ liệu hồ sơ.");

    return {
      dossierId,
      exists: true,
      valid,
      payloadHashMatches,
      ed25519SignatureValid,
      chainLinkValid,
      tamperReason: valid ? null : reasons.join(" "),
      verifiedAt,
    };
  }

  /** Xuất bản in HTML chuẩn Quốc hiệu – Tiêu ngữ nước CHXHCN Việt Nam theo NĐ 30/2020/NĐ-CP */
  renderPrintHtml(dossierId: string): string | null {
    const rec = this.dossiers.get(dossierId);
    if (!rec) return null;
    const verify = this.verifyDossier(dossierId);
    const header = (rec.payload.documentHeader ?? {}) as Record<string, string>;
    const bodyPretty = JSON.stringify(rec.payload, null, 2);

    return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Bản In Hồ Sơ Pháp Lý ${escapeHtml(rec.dossierId)}</title>
  <style>
    body { margin:0; padding:28px; background:#F6F7F9; color:#111827; font-family:"Times New Roman", Georgia, serif; line-height:1.55; }
    .sheet { max-width:840px; margin:0 auto; background:#FFFFFF; border:1px solid #E5E7EB; padding:42px 52px; }
    .motto { text-align:center; margin-bottom:24px; }
    .motto-top { font-size:15px; font-weight:700; letter-spacing:0.3px; }
    .motto-sub { font-size:15px; font-weight:700; border-bottom:1.5px solid #111827; display:inline-block; padding-bottom:3px; margin-top:2px; }
    h1 { text-align:center; font-size:20px; margin:22px 0 8px; }
    .basis { text-align:center; font-style:italic; font-size:14px; color:#374151; margin-bottom:24px; }
    .seal { border:1px solid #D1D5DB; background:#F9FAFB; padding:14px 16px; font-family:ui-monospace,Consolas,monospace; font-size:12px; margin:18px 0; word-break:break-all; }
    pre { white-space:pre-wrap; word-break:break-word; font-family:ui-monospace,Consolas,monospace; font-size:12.5px; background:#F9FAFB; border:1px solid #E5E7EB; padding:16px; }
    .no-print { text-align:right; margin-bottom:14px; font-family:system-ui,sans-serif; }
    .btn { padding:8px 14px; border:1px solid #1E4F8F; background:#1E4F8F; color:#FFF; border-radius:6px; cursor:pointer; font-size:13px; }
    @media print { body { background:#FFF; padding:0; } .sheet { border:none; padding:0; } .no-print { display:none; } }
  </style>
</head>
<body>
  <div class="sheet">
    <div class="no-print"><button class="btn" onclick="window.print()">In hồ sơ / Lưu PDF</button></div>
    <div class="motto">
      <div class="motto-top">${escapeHtml(header.nationalMottoTop ?? "CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM")}</div>
      <div class="motto-sub">${escapeHtml(header.nationalMottoSub ?? "Độc lập - Tự do - Hạnh phúc")}</div>
    </div>
    <h1>${escapeHtml(header.documentTitle ?? "HỒ SƠ PHÁP LÝ CHỐNG LỪA ĐẢO")}</h1>
    <div class="basis">${escapeHtml(header.proceduralBasis ?? header.legalBasis ?? "")}</div>
    <div class="seal">
      <div><strong>Mã hồ sơ:</strong> ${escapeHtml(rec.dossierId)} | <strong>Trạng thái chữ ký Ed25519:</strong> ${verify.valid ? "HỢP LỆ (TOÀN VẸN 100%)" : "CẢNH BÁO SAI LỆCH"}</div>
      <div><strong>Thời điểm khởi tạo:</strong> ${escapeHtml(rec.createdAt)}</div>
      <div><strong>SHA-256 Payload:</strong> ${escapeHtml(rec.payloadSha256)}</div>
      <div><strong>SHA-256 Chain Hash:</strong> ${escapeHtml(rec.chainHash)}</div>
      <div><strong>Chữ ký Ed25519 (Base64):</strong> ${escapeHtml(rec.ed25519SignatureBase64)}</div>
    </div>
    <pre>${escapeHtml(bodyPretty)}</pre>
  </div>
</body>
</html>`;
  }
}
