import { sha256HexSync } from "@hackathon/security-core";
import { listScamGraphCampaigns } from "../src/heavy-lab/scam-knowledge-graph.js";

/**
 * MÁY 3 (QUÂN) — OMEGA LAB #3: OASIS STIX 2.1 THREAT INTELLIGENCE EXPORTER
 * Route: GET /api/v1/scam/omega/stix-bundle (?download=1)
 * Xuất gói tình báo chuẩn quốc tế OASIS STIX 2.1 sẵn sàng nạp thẳng vào Splunk, MISP, OpenCTI, NCSC.
 */

export interface StixObjectBase {
  type: string;
  spec_version: "2.1";
  id: string;
  created: string;
  modified: string;
  created_by_ref?: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: "bundle";
  spec_version: "2.1";
  id: string;
  created: string;
  objects: StixObjectBase[];
}

/** Sinh UUID chuẩn RFC 4122 tất định từ chuỗi khóa để SIEM/MISP/OpenCTI chống trùng lặp */
function deterministicStixId(stixType: string, seedKey: string): string {
  const h = sha256HexSync(`STIX21|${stixType}|${seedKey}`);
  const uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
  return `${stixType}--${uuid}`;
}

export function exportStix21Bundle(nowIso: string = new Date().toISOString()): StixBundle {
  const objects: StixObjectBase[] = [];

  // 1. Identity (Nhà xuất bản dữ liệu tình báo TrustShield VN)
  const identityId = deterministicStixId("identity", "trustshield-vn-m3-antiscam");
  objects.push({
    type: "identity",
    spec_version: "2.1",
    id: identityId,
    created: "2026-01-01T00:00:00.000Z",
    modified: nowIso,
    name: "TrustShield VN — Anti-Scam & AI Defense Center (M3)",
    identity_class: "organization",
    sectors: ["financial-services", "government-national", "technology"],
    contact_information: "soc@trustshield-vn.local",
  });

  // 2. Threat Actors (3 nhóm tội phạm mạng mục tiêu Việt Nam)
  const actorRatId = deterministicStixId("threat-actor", "vn-vneid-rat-syndicate");
  const actorCryptoId = deterministicStixId("threat-actor", "sea-pig-butchering-ring");
  const actorBecId = deterministicStixId("threat-actor", "vn-enterprise-bec-group");

  objects.push(
    {
      type: "threat-actor",
      spec_version: "2.1",
      id: actorRatId,
      created: "2026-01-15T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "VNeID-Accessibility RAT Syndicate (Simulated)",
      description: "Nhóm mạo danh Công an / Tổng cục Thuế phát tán tệp .APK chiếm quyền Trợ năng Android và đánh cắp SMS OTP.",
      threat_actor_types: ["crime-syndicate"],
      sophistication: "advanced",
      primary_motivation: "personal-gain",
    },
    {
      type: "threat-actor",
      spec_version: "2.1",
      id: actorCryptoId,
      created: "2026-02-01T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "Mekong Pig-Butchering & Web3 Drainer Ring (Simulated)",
      description: "Đường dây đầu tư sàn USDT giả, cưỡng ép thuế rút 20% và hợp đồng thông minh approve(MAX_UINT256).",
      threat_actor_types: ["crime-syndicate"],
      sophistication: "intermediate",
      primary_motivation: "personal-gain",
    },
    {
      type: "threat-actor",
      spec_version: "2.1",
      id: actorBecId,
      created: "2026-02-10T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "VN Corporate BEC & FakeBill Collective (Simulated)",
      description: "Nhóm lừa đảo email CEO Fraud (Reply-To Hijack, Lookalike Domain) và biên lai chuyển khoản giả mất EXIF.",
      threat_actor_types: ["crime-syndicate"],
      sophistication: "intermediate",
      primary_motivation: "personal-gain",
    },
  );

  // 3. Malware Objects (VNeID .apk RAT, eTax Dropper, Telegram Phishing Kit)
  const malwareVneidId = deterministicStixId("malware", "vneid-fake-accessibility-rat-apk");
  const malwareTelegramKitId = deterministicStixId("malware", "vn-bank-telegram-exfil-phishing-kit");
  const malwareWeb3DrainerId = deterministicStixId("malware", "erc20-max-uint256-drainer");

  objects.push(
    {
      type: "malware",
      spec_version: "2.1",
      id: malwareVneidId,
      created: "2026-02-15T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "Fake-VNeID Android Accessibility RAT (.APK)",
      description: "Trojan ngân hàng mạo danh com.vnid lạm dụng BIND_ACCESSIBILITY_SERVICE + READ_SMS + SYSTEM_ALERT_WINDOW.",
      malware_types: ["remote-access-trojan", "spyware", "trojan"],
      is_family: true,
      capabilities: ["captures-input-peripherals", "exfiltrates-data", "controls-local-machine"],
    },
    {
      type: "malware",
      spec_version: "2.1",
      id: malwareTelegramKitId,
      created: "2026-03-01T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "VN Banking Telegram-Bot Exfil Phishing Kit",
      description: "Bộ HTML/JS giả mạo giao diện ngân hàng VN tuồn trực tiếp mật khẩu & OTP qua api.telegram.org/bot.../sendMessage.",
      malware_types: ["spyware"],
      is_family: true,
    },
    {
      type: "malware",
      spec_version: "2.1",
      id: malwareWeb3DrainerId,
      created: "2026-03-10T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: "Web3 Unlimited-Approval Wallet Drainer",
      description: "Bộ dApp giả mạo kích hoạt approve(MAX_UINT256) và setApprovalForAll(..., true) rút sạch tài sản ví Web3.",
      malware_types: ["trojan"],
      is_family: true,
    },
  );

  // 4. Campaigns kéo trực tiếp từ Scam Knowledge Graph (5 chiến dịch)
  const graphCatalog = listScamGraphCampaigns();
  const campaignStixIds = new Map<string, string>();
  for (const camp of graphCatalog.campaigns) {
    const cid = deterministicStixId("campaign", camp.campaignId);
    campaignStixIds.set(camp.campaignId, cid);
    objects.push({
      type: "campaign",
      spec_version: "2.1",
      id: cid,
      created: "2026-03-01T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: camp.name,
      description: `Chiến dịch mô phỏng (${camp.campaignId}) — Kỹ thuật: ${camp.tactic}. Liên kết ${camp.linkedEntityCount} thực thể trong Mule Ring Graph.`,
      objective: "Chiếm đoạt tài sản tài chính công dân & doanh nghiệp Việt Nam",
      labels: [camp.severity.toLowerCase(), "vietnam-anti-scam-2026"],
    });
  }

  // 5. Indicators với STIX 2.1 Patterning chuẩn quốc tế (Domain, URL, SHA-256 APK, BEC Email)
  const indicatorDefs: ReadonlyArray<{
    key: string;
    name: string;
    description: string;
    pattern: string;
    indicatorTypes: string[];
    targetRef: string;
    confidence: number;
  }> = [
    {
      key: "dom-vneid-login-verify",
      name: "Phishing Domain: vneid.login-verify.top",
      description: "Tên miền subdomain giả mạo VNeID phát tán tệp .APK độc hại",
      pattern: "[domain-name:value = 'vneid.login-verify.top']",
      indicatorTypes: ["malicious-activity", "attribution"],
      targetRef: malwareVneidId,
      confidence: 96,
    },
    {
      key: "dom-vcb-login-verify",
      name: "Phishing Domain: vietcombank.login-verify.top",
      description: "Tên miền giả mạo Vietcombank chạy Phishing Kit tuồn OTP về Telegram Bot",
      pattern: "[domain-name:value = 'vietcombank.login-verify.top']",
      indicatorTypes: ["malicious-activity"],
      targetRef: malwareTelegramKitId,
      confidence: 95,
    },
    {
      key: "dom-ctv-shopee-vip",
      name: "Task Scam Domain: ctv-shopee-vip.xyz",
      description: "Cổng web lừa đảo tuyển CTV Shopee chốt đơn hoa hồng",
      pattern: "[domain-name:value = 'ctv-shopee-vip.xyz']",
      indicatorTypes: ["malicious-activity"],
      targetRef: campaignStixIds.get("CAMP-SHOPEE-CTV-2026") ?? actorBecId,
      confidence: 92,
    },
    {
      key: "dom-taobill-nhanh",
      name: "Fake Receipt Generator Domain: taobill-nhanh.top",
      description: "Công cụ web tạo ảnh biên lai chuyển khoản giả mạo ngân hàng VN",
      pattern: "[domain-name:value = 'taobill-nhanh.top']",
      indicatorTypes: ["malicious-activity"],
      targetRef: campaignStixIds.get("CAMP-FAKEBILL-SHIPPER-2026") ?? actorBecId,
      confidence: 90,
    },
    {
      key: "dom-binance-vip",
      name: "Fake Crypto Exchange Domain: binance-vip.top",
      description: "Sàn USDT giả mạo Binance (Pig-Butchering & Web3 Drainer)",
      pattern: "[domain-name:value = 'binance-vip.top']",
      indicatorTypes: ["malicious-activity"],
      targetRef: malwareWeb3DrainerId,
      confidence: 97,
    },
    {
      key: "dom-okx-pro",
      name: "Fake Crypto Exchange Domain: okx-pro.xyz",
      description: "Sàn tiền ảo giả mạo OKX ép đóng thuế 20% mới cho rút tiền",
      pattern: "[domain-name:value = 'okx-pro.xyz']",
      indicatorTypes: ["malicious-activity"],
      targetRef: malwareWeb3DrainerId,
      confidence: 95,
    },
    {
      key: "apk-vneid-rat-hash",
      name: "Malicious APK Hash: VNeID_DinhDanh_Muc2_2026.apk",
      description: "Mã băm SHA-256 mô phỏng của gói Android .APK chiếm quyền Trợ năng RAT",
      pattern: `[file:hashes.'SHA-256' = '${sha256HexSync("VNeID_DinhDanh_Muc2_2026.apk:SIMULATED_RAT")}']`,
      indicatorTypes: ["malicious-activity"],
      targetRef: malwareVneidId,
      confidence: 99,
    },
    {
      key: "bec-lookalike-email",
      name: "BEC Lookalike Sender: accounting@vietc0mbank.com.vn",
      description: "Email giả mạo tên miền đối tác (Levenshtein 1 ký tự) phát tán tệp .xlsm/.pdf.exe",
      pattern: "[email-addr:value = 'accounting@vietc0mbank.com.vn']",
      indicatorTypes: ["malicious-activity"],
      targetRef: actorBecId,
      confidence: 94,
    },
    {
      key: "url-vneid-apk-drop",
      name: "Malware Dropper URL: https://vneid.login-verify.top/update.apk",
      description: "Đường dẫn tải trực tiếp mã độc VNeID.apk ngoài CH Play",
      pattern: "[url:value = 'https://vneid.login-verify.top/update.apk']",
      indicatorTypes: ["malicious-activity"],
      targetRef: malwareVneidId,
      confidence: 98,
    },
  ];

  for (const ind of indicatorDefs) {
    const indId = deterministicStixId("indicator", ind.key);
    objects.push({
      type: "indicator",
      spec_version: "2.1",
      id: indId,
      created: "2026-03-15T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      name: ind.name,
      description: ind.description,
      indicator_types: ind.indicatorTypes,
      pattern: ind.pattern,
      pattern_type: "stix",
      valid_from: "2026-01-01T00:00:00.000Z",
      confidence: ind.confidence,
    });

    // Relationship: indicator --indicates--> target
    objects.push({
      type: "relationship",
      spec_version: "2.1",
      id: deterministicStixId("relationship", `${ind.key}:indicates`),
      created: "2026-03-15T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      relationship_type: "indicates",
      source_ref: indId,
      target_ref: ind.targetRef,
    });
  }

  // 6. Relationships giữa Campaigns, Malware & Threat Actors
  const relPairs: ReadonlyArray<[string, string, string, string]> = [
    ["camp-vneid-uses-rat", campaignStixIds.get("CAMP-VNEID-APK-2026")!, "uses", malwareVneidId],
    ["camp-vneid-attr", campaignStixIds.get("CAMP-VNEID-APK-2026")!, "attributed-to", actorRatId],
    ["camp-shopee-attr", campaignStixIds.get("CAMP-SHOPEE-CTV-2026")!, "attributed-to", actorBecId],
    ["camp-fakebill-attr", campaignStixIds.get("CAMP-FAKEBILL-SHIPPER-2026")!, "attributed-to", actorBecId],
    ["camp-deepfake-attr", campaignStixIds.get("CAMP-DEEPFAKE-LOAN-2026")!, "attributed-to", actorCryptoId],
    ["camp-mule-attr", campaignStixIds.get("CAMP-MULE-SMURFING-10M")!, "attributed-to", actorRatId],
    ["actor-crypto-uses-drainer", actorCryptoId, "uses", malwareWeb3DrainerId],
    ["actor-rat-uses-tgkit", actorRatId, "uses", malwareTelegramKitId],
  ];

  for (const [key, src, relType, dst] of relPairs) {
    if (!src || !dst) continue;
    objects.push({
      type: "relationship",
      spec_version: "2.1",
      id: deterministicStixId("relationship", key),
      created: "2026-03-15T00:00:00.000Z",
      modified: nowIso,
      created_by_ref: identityId,
      relationship_type: relType,
      source_ref: src,
      target_ref: dst,
    });
  }

  return {
    type: "bundle",
    spec_version: "2.1",
    id: deterministicStixId("bundle", `trustshield-vn-stix-bundle-${objects.length}`),
    created: nowIso,
    objects,
  };
}
