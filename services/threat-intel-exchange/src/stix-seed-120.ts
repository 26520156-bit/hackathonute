import { sha256HexSync } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Kho dữ liệu khởi tạo 124 chỉ báo STIX 2.1 chuẩn quốc tế OASIS cho 4 bộ sưu tập TAXII 2.1 Việt Nam 2026.
 * Tuân thủ Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & NĐ 356/2025/NĐ-CP (kế thừa NĐ 13/2023): toàn bộ SĐT & STK đã băm SHA-256 & che mờ.
 */

export type ExchangeCollectionId =
  | "vn-banking-phishing"
  | "vn-mule-accounts-hashed"
  | "vn-vneid-malware-apks"
  | "vn-bec-crypto-scams";

export interface TaxiiCollectionMeta {
  id: ExchangeCollectionId;
  title: string;
  description: string;
  can_read: boolean;
  can_write: boolean;
  media_types: string[];
}

export interface StixIndicatorObject {
  type: "indicator";
  spec_version: "2.1";
  id: string;
  created: string;
  modified: string;
  name: string;
  description: string;
  indicator_types: string[];
  pattern: string;
  pattern_type: "stix";
  valid_from: string;
  confidence: number;
  labels: string[];
  /** Trường mở rộng nội bộ sàn trao đổi (tương thích STIX 2.1 custom properties x_*) */
  x_collection_id: ExchangeCollectionId;
  x_indicator_kind: "domain" | "url" | "apk_sha256" | "mule_account_hash" | "email";
  x_value: string;
  x_masked_display: string;
  x_simulated: true;
}

export const TAXII_COLLECTIONS: readonly TaxiiCollectionMeta[] = [
  {
    id: "vn-banking-phishing",
    title: "Tên miền Phishing Ngân hàng & Ví điện tử VN",
    description: "Tập chỉ báo tên miền giả mạo 15 ngân hàng thương mại & ví điện tử tại Việt Nam (mô phỏng).",
    can_read: true,
    can_write: true,
    media_types: ["application/stix+json;version=2.1"],
  },
  {
    id: "vn-mule-accounts-hashed",
    title: "Tài khoản Mule & SĐT Lừa đảo Ẩn danh (SHA-256)",
    description: "Chỉ báo tài khoản trung gian rửa tiền & SĐT lừa đảo đã băm SHA-256 và che mờ chuẩn Nghị định 13 (mô phỏng).",
    can_read: true,
    can_write: true,
    media_types: ["application/stix+json;version=2.1"],
  },
  {
    id: "vn-vneid-malware-apks",
    title: "Mã độc VNeID / Thuế / EVN .APK (RAT Accessibility)",
    description: "Mã băm SHA-256 tệp .APK và đường dẫn phát tán Trojan chiếm quyền Trợ năng Android (mô phỏng).",
    can_read: true,
    can_write: true,
    media_types: ["application/stix+json;version=2.1"],
  },
  {
    id: "vn-bec-crypto-scams",
    title: "Email BEC CEO-Fraud, Sàn USDT Giả & Web3 Drainer",
    description: "Tên miền đối tác giả mạo BEC, sàn Crypto Pig-Butchering và hợp đồng Web3 rút ví (mô phỏng).",
    can_read: true,
    can_write: true,
    media_types: ["application/stix+json;version=2.1"],
  },
];

export function deterministicUuid(prefix: string, seed: string): string {
  const h = sha256HexSync(`TAXII21|${prefix}|${seed}`);
  return `${prefix}--${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const PHISHING_DOMAINS_36: readonly [string, string][] = [
  ["vietcombank.login-verify.top", "Vietcombank"],
  ["vcbdigibank-huyphi.xyz", "Vietcombank"],
  ["vietcombank-sinhtrac.click", "Vietcombank"],
  ["mbbank-verify-otp.top", "MBBank"],
  ["mbbank-nanghanmuc.xyz", "MBBank"],
  ["mbbank-capnhat.icu", "MBBank"],
  ["techcombank-secure.top", "Techcombank"],
  ["tcb-hoantien.xyz", "Techcombank"],
  ["techcombank-kyc.click", "Techcombank"],
  ["bidv-smartbanking-vn.top", "BIDV"],
  ["bidv-xacminh.xyz", "BIDV"],
  ["bidv-khoathe.icu", "BIDV"],
  ["vietinbank-ipay-auth.top", "VietinBank"],
  ["vietinbank-huygoi.xyz", "VietinBank"],
  ["acbone-verify.top", "ACB"],
  ["acb-nanghanmuc.click", "ACB"],
  ["vpbank-neo-quatang.top", "VPBank"],
  ["vpbank-hoanphi.xyz", "VPBank"],
  ["tpbank-ebank-vn.top", "TPBank"],
  ["tpb-sinhtrac.click", "TPBank"],
  ["agribank-plus-vn.top", "Agribank"],
  ["agribank-xacminh.xyz", "Agribank"],
  ["sacombank-pay-verify.top", "Sacombank"],
  ["sacombank-huyphi.icu", "Sacombank"],
  ["myvib-card-limit.top", "VIB"],
  ["hdbank-online-vn.xyz", "HDBank"],
  ["shb-mobile-auth.top", "SHB"],
  ["momo-nhanthuong.click", "MoMo"],
  ["vimomo-xacminh.top", "MoMo"],
  ["zalopay-hoantien.xyz", "ZaloPay"],
  ["vnpay-qr-verify.top", "VNPay"],
  ["shopee-hoantien.click", "Shopee"],
  ["ctv-shopee-vip.xyz", "Shopee"],
  ["ghtk-giaohang.xyz", "GHTK"],
  ["viettelpost-cod.top", "Viettel Post"],
  ["taobill-nhanh.top", "FakeBill"],
];

const VNEID_MALWARE_28: readonly [string, string, "apk_sha256" | "url"][] = [
  ["VNeID_DinhDanh_Muc2_2026.apk", "VNeID RAT chiếm quyền Accessibility + READ_SMS", "apk_sha256"],
  ["VNeID_CapNhat_DanCu_v4.apk", "Trojan VNeID giả mạo phủ màn hình đen", "apk_sha256"],
  ["eTax_Mobile_HoanThue_2026.apk", "Mã độc Tổng cục Thuế đánh cắp SmartOTP", "apk_sha256"],
  ["EVN_CSKH_GachNo_Dien.apk", "Mã độc giả Điện lực EVN chiếm điều khiển từ xa", "apk_sha256"],
  ["DichVuCong_QuocGia_Pro.apk", "Dropper cài payload ngân hàng giai đoạn 2", "apk_sha256"],
  ["VssID_BHXH_CapNhat.apk", "Mã độc giả BHXH Việt Nam đọc SMS OTP", "apk_sha256"],
  ["CSGT_PhatNguoi_Online.apk", "Trojan giả ứng dụng nộp phạt giao thông", "apk_sha256"],
  ["BoCongAn_XacMinh_CCCD.apk", "Mã độc giả mạo Bộ Công An RAT", "apk_sha256"],
  ["SinhTracHoc_NganHang_C06.apk", "Trojan giả công cụ quét sinh trắc học C06", "apk_sha256"],
  ["HoanTien_Shopee_COD.apk", "Mã độc giả hoàn tiền đơn hàng Shopee", "apk_sha256"],
  ["HuyHoiVien_Shipper_GHTK.apk", "Trojan giả hủy gói hội viên Shipper", "apk_sha256"],
  ["UltraSupport_Remote_VN.apk", "Công cụ RAT điều khiển màn hình ẩn danh", "apk_sha256"],
  ["eTax_QuyetToan_Thue_TNCN.apk", "Dropper đánh cắp tài khoản kế toán doanh nghiệp", "apk_sha256"],
  ["EVN_HaNoi_HoaDon_Moi.apk", "Mã độc giả CSKH EVN Hà Nội", "apk_sha256"],
  ["https://vneid.login-verify.top/update.apk", "Link phát tán trực tiếp VNeID.apk", "url"],
  ["https://dichvucong-capnhat.xyz/dvc-2026.apk", "Link tải Dịch vụ công giả mạo", "url"],
  ["https://thuedientu-verify.top/etax-hoanthue.apk", "Link tải eTax Mobile giả", "url"],
  ["https://cskh-evnhanoi.dichvu-online.xyz/evn.apk", "Link phát tán ứng dụng EVN giả", "url"],
  ["https://vssid-capnhat.click/bhxh-v3.apk", "Link tải VssID giả mạo", "url"],
  ["https://phatnguoi-csgt.top/tracuu.apk", "Link tải app phạt nguội giả", "url"],
  ["https://vneid-muc2.icu/dinhdanh.xapk", "Link phát tán gói .xapk VNeID giả", "url"],
  ["https://sinhtrachoc-c06.xyz/verify.apk", "Link cài app sinh trắc học giả", "url"],
  ["https://evnhcmc-cskh.top/gachno.apk", "Link giả EVN TP.HCM", "url"],
  ["https://gdt-hoanthue.click/etax.apk", "Link giả Tổng cục Thuế", "url"],
  ["https://bocongan-dinhdanh.xyz/vneid.apk", "Link mạo danh Bộ Công An", "url"],
  ["https://huyhoivien-ghtk.top/support.apk", "Link giả hủy hội viên GHTK", "url"],
  ["https://hoantien-shopee.icu/claim.apk", "Link giả hoàn tiền Shopee", "url"],
  ["https://baohiemxahoi-vn.top/vssid.apk", "Link giả BHXH Việt Nam", "url"],
];

const BEC_CRYPTO_28: readonly [string, "domain" | "email", string][] = [
  ["binance-vip.top", "domain", "Sàn USDT giả mạo Binance (Pig-Butchering thuế 20%)"],
  ["okx-pro.xyz", "domain", "Sàn tiền ảo giả mạo OKX ép phí giải băng"],
  ["bybit-vn.click", "domain", "Sàn staking ảo cam kết lãi 3-5%/ngày"],
  ["coinbase-vip.icu", "domain", "Trang kết nối ví Drainer approve MAX_UINT256"],
  ["metamask-verify.top", "domain", "Trang đánh cắp 12/24 từ Seed Phrase MetaMask"],
  ["trustwallet-sync.xyz", "domain", "Trang thu thập Private Key ví Trust Wallet"],
  ["mt5-vip-forex.top", "domain", "Sàn Forex MT5 giả có thầy đọc lệnh kéo vốn"],
  ["exness-pro-vn.xyz", "domain", "Sàn ngoại hối giả mạo Exness"],
  ["usdt-otc-fast.top", "domain", "Cổng quy đổi USDT không định danh cho cụm Mule"],
  ["airdrop-claim-vip.xyz", "domain", "Web3 Drainer gọi setApprovalForAll(..., true)"],
  ["eth-staking-bonus.click", "domain", "Trang ký chữ ký mù permit/eth_sign rút ví"],
  ["sanvang-quocte.top", "domain", "Sàn đầu tư vàng ảo kịch bản nuôi lợn tình cảm"],
  ["bo-keovebo.xyz", "domain", "Sàn quyền chọn nhị phân BO kéo về bờ giả"],
  ["remitano-vn-pro.top", "domain", "Trang giả mạo sàn P2P Remitano"],
  ["accounting@vietc0mbank.com.vn", "email", "Email BEC Lookalike giả Vietcombank (Levenshtein 1)"],
  ["ceo.urgent@congty-partner.xyz", "email", "Email CEO Fraud ép chuyển gấp trước 16h"],
  ["finance@techc0mbank.com.vn", "email", "Email đổi STK đối tác giả mạo"],
  ["billing@mbb4nk.com.vn", "email", "Email đính kèm hóa đơn .pdf.exe"],
  ["tax-refund@gdt-gov.top", "email", "Email giả Tổng cục Thuế chứa HTML smuggling"],
  ["invoice@vietinb4nk.vn", "email", "Email giả mạo gửi macro .xlsm độc hại"],
  ["director-vn@gmail-corp.xyz", "email", "Reply-To Hijack giả danh Tổng Giám đốc"],
  ["cfo-approve@partner-pay.top", "email", "Email BEC yêu cầu cập nhật bank details"],
  ["customs-fee@dhl-vn-tax.xyz", "email", "Email giả hải quan đòi phí thông quan thùng quà"],
  ["hr-payroll@corp-update.top", "email", "Email phishing đánh cắp tài khoản kế toán"],
  ["support@binance-vip.top", "email", "Email giả hỗ trợ sàn bắt đóng thuế 20%"],
  ["security@okx-pro.xyz", "email", "Email giả cảnh báo khóa ví đòi Seed Phrase"],
  ["verify@vneid-gov.top", "email", "Email giả thông báo định danh VNeID"],
  ["cod-refund@ghtk-giaohang.xyz", "email", "Email giả hoàn tiền COD vận chuyển"],
];

export function buildSeedStixIndicators(baseTimestampIso = "2026-12-01T00:00:00.000Z"): StixIndicatorObject[] {
  const out: StixIndicatorObject[] = [];
  const baseMs = Date.parse(baseTimestampIso);
  let seq = 0;

  const tsFor = (offsetHours: number) => new Date(baseMs + offsetHours * 3_600_000).toISOString();

  // 1. 36 Banking/Wallet Phishing Domains
  for (const [domain, brand] of PHISHING_DOMAINS_36) {
    seq += 1;
    const ts = tsFor(seq);
    out.push({
      type: "indicator",
      spec_version: "2.1",
      id: deterministicUuid("indicator", `phish:${domain}`),
      created: ts,
      modified: ts,
      name: `Tên miền Phishing mạo danh ${brand}: ${domain}`,
      description: `Chỉ báo tên miền giả mạo thương hiệu ${brand} tại Việt Nam (dữ liệu mô phỏng).`,
      indicator_types: ["malicious-activity", "attribution"],
      pattern: `[domain-name:value = '${domain}']`,
      pattern_type: "stix",
      valid_from: ts,
      confidence: 92,
      labels: ["phishing", brand.toLowerCase().replace(/\s+/g, "-"), "simulated-vn-2026"],
      x_collection_id: "vn-banking-phishing",
      x_indicator_kind: "domain",
      x_value: domain,
      x_masked_display: domain,
      x_simulated: true,
    });
  }

  // 2. 32 Hashed Mule Accounts & Phones (Decree 13 Safe — ZERO raw PII!)
  for (let i = 1; i <= 32; i++) {
    seq += 1;
    const ts = tsFor(seq);
    const isPhone = i > 20;
    const simSeed = isPhone ? `SIM_MULE_PHONE_${String(i).padStart(3, "0")}` : `SIM_MULE_ACC_${String(i).padStart(3, "0")}`;
    const digest = sha256HexSync(simSeed);
    const masked = isPhone
      ? `06${i % 10}***${String(100 + i).slice(-3)}`
      : `${190 + (i % 9)}***${String(8000 + i * 17).slice(-4)}`;
    const role = i % 3 === 0 ? "Mule chia nhỏ < 10tr né QĐ 2345" : i % 2 === 0 ? "Tài khoản thu gom CTV Shopee" : "Tài khoản nhận tiền giả Công an";

    out.push({
      type: "indicator",
      spec_version: "2.1",
      id: deterministicUuid("indicator", `mule:${digest}`),
      created: ts,
      modified: ts,
      name: `${isPhone ? "SĐT lừa đảo" : "Tài khoản Mule"} ẩn danh ${masked}`,
      description: `${role} — lưu duy nhất mã băm SHA-256 tuân thủ Luật 91/2025/QH15 & NĐ 356/2025/NĐ-CP (kế thừa NĐ 13/2023, dữ liệu mô phỏng).`,
      indicator_types: ["malicious-activity"],
      pattern: `[x-vn-mule-account:sha256_hash = '${digest}']`,
      pattern_type: "stix",
      valid_from: ts,
      confidence: 90,
      labels: ["mule-ring", "decree-13-hashed", "simulated-vn-2026"],
      x_collection_id: "vn-mule-accounts-hashed",
      x_indicator_kind: "mule_account_hash",
      x_value: digest,
      x_masked_display: `${masked} (sha256:${digest.slice(0, 12)})`,
      x_simulated: true,
    });
  }

  // 3. 28 VNeID / Tax / EVN Malware APKs & Dropper URLs
  for (const [val, desc, kind] of VNEID_MALWARE_28) {
    seq += 1;
    const ts = tsFor(seq);
    const isHash = kind === "apk_sha256";
    const hashVal = isHash ? sha256HexSync(`SIM_APK_RAT:${val}`) : val;
    out.push({
      type: "indicator",
      spec_version: "2.1",
      id: deterministicUuid("indicator", `apk:${val}`),
      created: ts,
      modified: ts,
      name: isHash ? `Mã độc Android .APK: ${val}` : `Đường dẫn phát tán .APK: ${val}`,
      description: `${desc} (dữ liệu mô phỏng).`,
      indicator_types: ["malicious-activity"],
      pattern: isHash ? `[file:hashes.'SHA-256' = '${hashVal}']` : `[url:value = '${val}']`,
      pattern_type: "stix",
      valid_from: ts,
      confidence: 96,
      labels: ["malware-apk", "accessibility-rat", "simulated-vn-2026"],
      x_collection_id: "vn-vneid-malware-apks",
      x_indicator_kind: kind,
      x_value: hashVal,
      x_masked_display: isHash ? `${val} (${hashVal.slice(0, 14)}...)` : val,
      x_simulated: true,
    });
  }

  // 4. 28 BEC Email & Crypto/Web3 Drainer Indicators
  for (const [val, kind, desc] of BEC_CRYPTO_28) {
    seq += 1;
    const ts = tsFor(seq);
    out.push({
      type: "indicator",
      spec_version: "2.1",
      id: deterministicUuid("indicator", `beccrypto:${val}`),
      created: ts,
      modified: ts,
      name: kind === "email" ? `Email BEC giả mạo: ${val}` : `Sàn Crypto/Web3 Drainer: ${val}`,
      description: `${desc} (dữ liệu mô phỏng).`,
      indicator_types: ["malicious-activity"],
      pattern: kind === "email" ? `[email-addr:value = '${val}']` : `[domain-name:value = '${val}']`,
      pattern_type: "stix",
      valid_from: ts,
      confidence: 94,
      labels: [kind === "email" ? "bec-ceo-fraud" : "crypto-drainer", "simulated-vn-2026"],
      x_collection_id: "vn-bec-crypto-scams",
      x_indicator_kind: kind,
      x_value: val,
      x_masked_display: val,
      x_simulated: true,
    });
  }

  return out; // Tổng cộng 36 + 32 + 28 + 28 = 124 chỉ báo STIX 2.1!
}
