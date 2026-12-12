import { redactPiiForLlm } from "@hackathon/security-core";
import type { DisputeRecord, IndicatorView } from "./quorum-engine.js";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Chính sách Bảo vệ Dữ liệu Cá nhân trên STIX 2.1, Nhãn Lưu Trữ Nội Địa & Đồng Hồ SLA 72 Giờ:
 *  - Chặn & làm sạch rò rỉ PII công dân thô (CCCD 12 số, SĐT VN chưa che, Họ tên thật) trước khi nạp/phát tán STIX 2.1
 *    theo Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (Điều 7, 9, 14, 19) & NĐ 356/2025/NĐ-CP (kế thừa NĐ 13/2023 Điều 9 & 16).
 *  - Gắn nhãn lưu giữ dữ liệu nội địa `VN_LOCALIZATION_ND53` (Luật ANM 116/2025/QH15 Điều 25 & NĐ 333/2026 Điều 19-20, chuyển tiếp NĐ 53/2022).
 *  - Bộ đếm SLA 72 giờ công khai xử lý khiếu nại báo nhầm / gỡ sai sót (`GET /api/v1/taxii/legal-compliance-status`).
 */

export const VN_LOCALIZATION_TAG = "VN_LOCALIZATION_ND53" as const;
export const DISPUTE_SLA_HOURS = 72;

export interface StixPiiScanResult {
  hasRawCitizenPii: boolean;
  violations: string[];
  scrubbedText: string;
}

const RAW_CCCD_12_RE = /(?<![0-9a-fA-F])(0(?:0[12468]|1[0124579]|2[024567]|3[01345678]|4[0245689]|5[12468]|6[024678]|7[024579]|8[0234679]|9[123456])\d{9})(?![0-9a-fA-F])/;
const RAW_VN_PHONE_RE = /(?<![0-9a-fA-F])((?:\+84|84|0)(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-9])\d{7})(?![0-9a-fA-F])/;
const RAW_CITIZEN_NAME_LABEL_RE =
  /(?:[Hh]ọ\s*(?:và\s*)?tên|[Cc]hủ\s*(?:tài\s*khoản|[Tt][Kk])|[Nn]ạn\s*nhân|[Cc]ông\s*dân)\s*[:\-]\s*([\p{Lu}][\p{L}]+(?:\s+[\p{Lu}][\p{L}]+){1,4})/u;

export function scanRawCitizenPiiForStix(params: {
  value: string;
  name?: string;
  description?: string;
  collectionId?: string;
}): StixPiiScanResult {
  const combined = [params.value, params.name ?? "", params.description ?? ""].join(" ");
  const violations: string[] = [];

  if (RAW_CCCD_12_RE.test(combined)) {
    violations.push("RAW_CCCD_12_DIGITS_DETECTED (vi phạm nguyên tắc không lưu/phát tán CCCD thô — Luật 91/2025 & NĐ 356/2025)");
  }
  if (RAW_VN_PHONE_RE.test(combined)) {
    violations.push("RAW_VN_PHONE_UNMASKED_DETECTED (phải băm SHA-256 hoặc che mờ SĐT trước khi phát tán STIX 2.1)");
  }
  if (RAW_CITIZEN_NAME_LABEL_RE.test(combined)) {
    violations.push("RAW_CITIZEN_FULLNAME_DETECTED (cấm phát tán họ tên thật công dân trên nguồn tình báo mở)");
  }
  if (
    params.collectionId === "vn-mule-accounts-hashed" &&
    /^\d{8,19}$/.test(params.value.trim())
  ) {
    violations.push("RAW_UNHASHED_BANK_ACCOUNT_IN_MULE_COLLECTION (bộ sưu tập vn-mule-accounts-hashed CHỈ chấp nhận mã băm SHA-256 64 hex)");
  }

  let scrubbed = redactPiiForLlm(combined).sanitizedText;
  scrubbed = scrubbed.replace(RAW_CITIZEN_NAME_LABEL_RE, "[CITIZEN_NAME_REDACTED]");
  scrubbed = scrubbed.replace(RAW_CCCD_12_RE, "[CCCD_REDACTED]");
  scrubbed = scrubbed.replace(RAW_VN_PHONE_RE, "[PHONE_REDACTED]");

  return {
    hasRawCitizenPii: violations.length > 0,
    violations,
    scrubbedText: scrubbed,
  };
}

export function decorateStixWithVnRetentionPolicy<T extends Record<string, unknown>>(stixObj: T): T & {
  x_data_localization: typeof VN_LOCALIZATION_TAG;
  x_legal_retention_policy: {
    localizationLabel: typeof VN_LOCALIZATION_TAG;
    domesticStorageBasis: string;
    logRetentionMinMonths: number;
    privacyBasis: string;
    citizenPiiScrubbed: true;
  };
} {
  const desc = typeof stixObj.description === "string" ? stixObj.description : "";
  const scrubbedDesc = desc
    .replace(RAW_CITIZEN_NAME_LABEL_RE, "[CITIZEN_NAME_REDACTED]")
    .replace(RAW_CCCD_12_RE, "[CCCD_REDACTED]")
    .replace(RAW_VN_PHONE_RE, "[PHONE_REDACTED]");

  return {
    ...stixObj,
    ...(desc ? { description: scrubbedDesc } : {}),
    x_data_localization: VN_LOCALIZATION_TAG,
    x_legal_retention_policy: {
      localizationLabel: VN_LOCALIZATION_TAG,
      domesticStorageBasis:
        "Điều 25 Luật An ninh mạng 116/2025/QH15 & Điều 19–20 NĐ 333/2026/NĐ-CP (chuyển tiếp Điều 26 NĐ 53/2022/NĐ-CP)",
      logRetentionMinMonths: 12,
      privacyBasis:
        "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (Điều 7, 9, 14, 19) & NĐ 356/2025/NĐ-CP (kế thừa NĐ 13/2023)",
      citizenPiiScrubbed: true,
    },
  };
}

export interface TaxiiLegalComplianceStatus {
  service: "threat-intel-exchange";
  localizationLabel: typeof VN_LOCALIZATION_TAG;
  retentionMinMonths: number;
  privacyScrubberActive: true;
  rawPiiSubmissionsBlocked: number;
  zeroRawPiiInActiveIndicators: boolean;
  scannedIndicatorsCount: number;
  disputeSla72h: {
    slaHours: number;
    totalDisputes: number;
    resolvedDisputes: number;
    openWithin72h: number;
    breachedOver72h: number;
    slaCompliancePct: number;
  };
  legalFramework: string[];
  checkedAt: string;
}

export function buildTaxiiLegalComplianceStatus(params: {
  indicators: IndicatorView[];
  disputes: DisputeRecord[];
  rawPiiSubmissionsBlocked: number;
  nowMs?: number;
}): TaxiiLegalComplianceStatus {
  const nowMs = params.nowMs ?? Date.now();
  const slaMs = DISPUTE_SLA_HOURS * 3_600_000;

  let anyRawPii = false;
  for (const ind of params.indicators) {
    const scan = scanRawCitizenPiiForStix({
      value: ind.stix.x_value,
      name: ind.stix.name,
      description: ind.stix.description,
      collectionId: ind.collectionId,
    });
    if (scan.hasRawCitizenPii) {
      anyRawPii = true;
      break;
    }
  }

  let resolvedDisputes = 0;
  let openWithin72h = 0;
  let breachedOver72h = 0;

  for (const d of params.disputes) {
    const createdMs = Date.parse(d.createdAt);
    if (d.status === "RESOLVED_UNBLOCKED" || d.status === "REJECTED_MALICIOUS") {
      resolvedDisputes += 1;
      const resolvedMs = d.resolvedAt ? Date.parse(d.resolvedAt) : createdMs;
      if (Number.isFinite(createdMs) && Number.isFinite(resolvedMs) && resolvedMs - createdMs > slaMs) {
        breachedOver72h += 1;
      }
    } else {
      if (Number.isFinite(createdMs) && nowMs - createdMs > slaMs) {
        breachedOver72h += 1;
      } else {
        openWithin72h += 1;
      }
    }
  }

  const totalDisputes = params.disputes.length;
  const slaCompliancePct =
    totalDisputes === 0 ? 100 : Number((((totalDisputes - breachedOver72h) / totalDisputes) * 100).toFixed(2));

  return {
    service: "threat-intel-exchange",
    localizationLabel: VN_LOCALIZATION_TAG,
    retentionMinMonths: 12,
    privacyScrubberActive: true,
    rawPiiSubmissionsBlocked: params.rawPiiSubmissionsBlocked,
    zeroRawPiiInActiveIndicators: !anyRawPii,
    scannedIndicatorsCount: params.indicators.length,
    disputeSla72h: {
      slaHours: DISPUTE_SLA_HOURS,
      totalDisputes,
      resolvedDisputes,
      openWithin72h,
      breachedOver72h,
      slaCompliancePct,
    },
    legalFramework: [
      "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (Điều 7, 9, 14, 23) & NĐ 356/2025/NĐ-CP (thay NĐ 13/2023)",
      "Nghị định 330/2026/NĐ-CP (xử phạt vi phạm bảo vệ dữ liệu cá nhân & an ninh mạng)",
      "Luật An ninh mạng 116/2025/QH15 (Điều 25) & NĐ 333/2026/NĐ-CP (Điều 19–20, chuyển tiếp NĐ 53/2022)",
    ],
    checkedAt: new Date(nowMs).toISOString(),
  };
}
