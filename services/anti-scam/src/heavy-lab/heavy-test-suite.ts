import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { computeEla } from "@hackathon/security-core";
import {
  VN_BANK_RECEIPT_TEMPLATES,
  analyzeReceiptDeepTemplate,
  parseVietnameseAmountWords,
} from "./vn-bank-receipt-templates.js";
import {
  investigateScamGraph,
  listScamGraphCampaigns,
} from "./scam-knowledge-graph.js";
import { analyzeCryptoScam } from "./crypto-scam-inspector.js";
import { TrustGuardSDK } from "../../sdk/trustguard-sdk.js";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #4: PHÒNG THÍ NGHIỆM TẠO MẪU TẤN CÔNG & KIỂM THỬ HẠNG NẶNG
 * Chạy: npx.cmd tsx services/anti-scam/src/heavy-lab/heavy-test-suite.ts
 * Sinh tự động 5 bộ mẫu nhị phân/đồ thị thực tế + xác thực 100% Chrome Extension MV3 manifest.json.
 */

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  // CRC placeholder 4 bytes (0)
  return out;
}

/** Mẫu 1: Ảnh PNG chụp màn hình điện thoại sạch (1080x2340, có metadata iTXt gốc, mật độ nén hợp lệ) */
function buildCleanSmartphonePng(width: number, height: number, includeExifChunk: boolean): string {
  const sig = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrData = new Uint8Array(13);
  const ihdrView = new DataView(ihdrData.buffer);
  ihdrView.setUint32(0, width, false);
  ihdrView.setUint32(4, height, false);
  ihdrData[8] = 8; // bit depth
  ihdrData[9] = 2; // RGB
  const ihdr = makePngChunk("IHDR", ihdrData);

  const chunks: Uint8Array[] = [sig, ihdr];
  if (includeExifChunk) {
    const itxtPayload = new TextEncoder().encode("XML:com.apple.screenshot\0\0\0\0iOS Screenshot Exif ICC_PROFILE");
    chunks.push(makePngChunk("iTXt", itxtPayload));
  }

  // Tạo dữ liệu IDAT đủ lớn (> 0.04 byte/pixel cho kích thước thử nghiệm 450x960 ~ 25KB)
  const payloadSize = Math.max(20_000, Math.ceil(width * height * 0.06));
  const idatData = new Uint8Array(payloadSize);
  for (let i = 0; i < payloadSize; i++) idatData[i] = (i * 31 + 17) & 0xff;
  chunks.push(makePngChunk("IDAT", idatData));
  chunks.push(makePngChunk("IEND", new Uint8Array(0)));

  const totalLen = chunks.reduce((s, c) => s + c.length, 0);
  const full = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    full.set(c, pos);
    pos += c.length;
  }
  return Buffer.from(full).toString("base64");
}

/** Mẫu 2: Ảnh JPEG thật gài segment APP13 (8BIM / Adobe Photoshop) & Canva + SOF0 */
function buildPhotoshopCanvaJpeg(): string {
  const soi = Uint8Array.from([0xff, 0xd8]);

  // APP13 Photoshop 8BIM
  const app13Body = new TextEncoder().encode("Photoshop 3.0\x008BIM Adobe Photoshop CC 2026 Canva Export");
  const app13 = new Uint8Array(4 + app13Body.length);
  app13[0] = 0xff;
  app13[1] = 0xed;
  const app13Len = app13Body.length + 2;
  app13[2] = (app13Len >> 8) & 0xff;
  app13[3] = app13Len & 0xff;
  app13.set(app13Body, 4);

  // SOF0 (width=800, height=600 -> landscape sai tỉ lệ smartphone!)
  const sof0 = Uint8Array.from([
    0xff, 0xc0, 0x00, 0x0b, 0x08,
    0x02, 0x58, // height = 600
    0x03, 0x20, // width = 800
    0x01, 0x01, 0x11, 0x00,
  ]);

  const filler = new Uint8Array(15_000);
  for (let i = 0; i < filler.length; i++) filler[i] = (i * 13) & 0xff;
  const eoi = Uint8Array.from([0xff, 0xd9]);

  const total = soi.length + app13.length + sof0.length + filler.length + eoi.length;
  const out = new Uint8Array(total);
  let p = 0;
  for (const part of [soi, app13, sof0, filler, eoi]) {
    out.set(part, p);
    p += part.length;
  }
  return Buffer.from(out).toString("base64");
}

/** Mẫu 3: Buffer RGBA 128x128 bị cắt ghép cục bộ vùng số tiền (2 khối 16x16 sai lệch mạnh) cho computeEla */
function buildTamperedRgbaPair(): {
  width: number;
  height: number;
  originalRgba: Uint8Array;
  recompressedRgba: Uint8Array;
} {
  const width = 128;
  const height = 128;
  const originalRgba = new Uint8Array(width * height * 4);
  const recompressedRgba = new Uint8Array(width * height * 4);

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      const baseVal = 240;
      originalRgba[idx] = baseVal;
      originalRgba[idx + 1] = baseVal;
      originalRgba[idx + 2] = baseVal;
      originalRgba[idx + 3] = 255;

      // Vùng bị cắt ghép số tiền (x: 32..63, y: 48..63) lệch nén mạnh (+75) so với nền (+1)
      const isTamperedZone = x >= 32 && x < 64 && y >= 48 && y < 64;
      const delta = isTamperedZone ? 75 : 1;
      recompressedRgba[idx] = Math.max(0, baseVal - delta);
      recompressedRgba[idx + 1] = Math.max(0, baseVal - delta);
      recompressedRgba[idx + 2] = Math.max(0, baseVal - delta);
      recompressedRgba[idx + 3] = 255;
    }
  }

  return { width, height, originalRgba, recompressedRgba };
}

async function runHeavyTestSuite(): Promise<void> {
  const results: Array<{ name: string; pass: boolean; detail: string }> = [];
  const check = async (name: string, fn: () => Promise<string> | string) => {
    try {
      const detail = await fn();
      results.push({ name, pass: true, detail });
    } catch (err) {
      results.push({ name, pass: false, detail: err instanceof Error ? err.message : String(err) });
    }
  };

  // TEST 1: Kiểm tra đủ 12 khuôn mẫu ngân hàng/ví VN & ảnh PNG sạch (450x960 ~ tỉ lệ 2.13 iPhone/Android)
  await check("1. Clean Smartphone PNG + 12 VN Bank Templates", async () => {
    assert.equal(VN_BANK_RECEIPT_TEMPLATES.length, 12, "Phải có đúng 12 khuôn mẫu ngân hàng/ví VN");
    const cleanPng = buildCleanSmartphonePng(450, 960, true);
    const res = await analyzeReceiptDeepTemplate({
      fileName: "vcb-receipt-clean.png",
      mimeType: "image/png",
      imageBase64: cleanPng,
      bankNameHint: "Vietcombank",
      transactionRef: "FT261029988776",
      formattedAmountText: "5,000,000 VND",
      claimedAmountVnd: 5_000_000,
      amountInWords: "năm triệu đồng",
      timestampText: "10:25 Thứ Bảy, 12/12/2026",
    });
    assert.equal(res.data.verdict, "AUTHENTIC_LIKELY");
    assert.equal(res.data.exifStrippedDetected, false);
    assert.equal(res.data.matchedBankTemplate?.bankId, "VCB");
    assert.equal(res.data.templateDeviations.length, 0);
    assert.equal(res.data.amountWordsParsedVnd, 5_000_000);
    return `verdict=${res.data.verdict}, score=${res.data.suspicionScore}, bank=${res.data.matchedBankTemplate?.bankName}, deviations=0`;
  });

  // TEST 2: JPEG gài APP13 Photoshop 8BIM + Canva
  await check("2. Forged JPEG with Embedded Photoshop 8BIM & Canva", async () => {
    const forgedJpeg = buildPhotoshopCanvaJpeg();
    const res = await analyzeReceiptDeepTemplate({
      fileName: "mb-chuyenkhoan.jpg",
      mimeType: "image/jpeg",
      imageBase64: forgedJpeg,
      bankNameHint: "MBBank",
    });
    assert.equal(res.data.verdict, "HIGH_FORGERY_RISK");
    assert.ok(res.data.suspicionScore >= 85, `Expected score >= 85, got ${res.data.suspicionScore}`);
    assert.ok(res.data.detectedEditors.includes("Adobe Photoshop"), "Must detect Adobe Photoshop");
    assert.ok(res.data.detectedEditors.includes("Canva"), "Must detect Canva");
    return `verdict=${res.data.verdict}, score=${res.data.suspicionScore}, editors=[${res.data.detectedEditors.join(", ")}]`;
  });

  // TEST 3: Pixel-Level ELA (computeEla) phát hiện vùng cắt ghép cục bộ
  await check("3. Pixel-Level ELA Tampered RGBA Buffer (computeEla)", async () => {
    const probe = buildTamperedRgbaPair();
    const rawEla = computeEla(probe.originalRgba, probe.recompressedRgba, probe.width, probe.height);
    assert.ok(rawEla.anomalousBlockCount >= 2, `Expected >=2 anomalous blocks, got ${rawEla.anomalousBlockCount}`);
    assert.ok(rawEla.tamperingScore >= 55, `Expected tamperingScore >= 55, got ${rawEla.tamperingScore}`);

    const cleanPng = buildCleanSmartphonePng(450, 960, true);
    const deepRes = await analyzeReceiptDeepTemplate({
      fileName: "tcb-ela-tampered.png",
      mimeType: "image/png",
      imageBase64: cleanPng,
      bankNameHint: "Techcombank",
      elaPixelProbe: probe,
    });
    assert.equal(deepRes.data.verdict, "HIGH_FORGERY_RISK");
    assert.ok(
      deepRes.data.templateDeviations.some((d) => d.code === "PIXEL_ELA_LOCAL_TAMPERING"),
      "Must report PIXEL_ELA_LOCAL_TAMPERING",
    );
    return `anomalousBlocks=${rawEla.anomalousBlockCount}, elaScore=${rawEla.tamperingScore}/100, verdict=${deepRes.data.verdict}`;
  });

  // TEST 4: Bill Zalo mất sạch EXIF + sai định dạng mã giao dịch Techcombank + lệch số tiền bằng chữ vs số
  await check("4. EXIF-Stripped Techcombank Receipt (Bad Ref + Currency + Amount Words Mismatch)", async () => {
    const strippedPng = buildCleanSmartphonePng(450, 960, false); // Không có EXIF (giả lập gửi qua Zalo)
    assert.equal(parseVietnameseAmountWords("năm trăm nghìn đồng"), 500_000);

    const res = await analyzeReceiptDeepTemplate({
      fileName: "zalo-bill-reupload.png",
      mimeType: "image/png",
      imageBase64: strippedPng,
      bankNameHint: "Techcombank",
      transactionRef: "TCB-FAKE-999", // Sai chuẩn FT\d{12} của Techcombank
      formattedAmountText: "5.000.000 VNĐ", // Sai dấu phân cách '.' & đơn vị 'VNĐ' thay vì ',' & 'VND'
      claimedAmountVnd: 5_000_000,
      amountInWords: "năm trăm nghìn đồng", // Lệch 500k vs 5tr!
      timestampText: "32/13/2026 25:99", // Ngày giờ bất hợp lệ
    });

    assert.equal(res.data.exifStrippedDetected, true);
    assert.equal(res.data.verdict, "HIGH_FORGERY_RISK");
    assert.ok(res.data.suspicionScore >= 90);
    const codes = new Set(res.data.templateDeviations.map((d) => d.code));
    assert.ok(codes.has("EXIF_STRIPPED_SOCIAL_REUPLOAD"));
    assert.ok(codes.has("REF_FORMAT_MISMATCH"));
    assert.ok(codes.has("THOUSAND_SEPARATOR_MISMATCH"));
    assert.ok(codes.has("CURRENCY_UNIT_MISMATCH"));
    assert.ok(codes.has("AMOUNT_WORDS_VS_NUMBER_MISMATCH"));
    assert.ok(codes.has("TIMESTAMP_FORMAT_OR_INVALID"));
    return `score=${res.data.suspicionScore}, deviations=[${Array.from(codes).join(", ")}]`;
  });

  // TEST 5: Truy vết Đồ thị Mule Ring 3-Hop & Lan truyền Rủi ro (Risk Propagation)
  await check("5. Scam Knowledge Graph 3-Hop BFS & Risk Propagation", () => {
    const catalog = listScamGraphCampaigns();
    assert.equal(catalog.campaigns.length, 5, "Phải có đúng 5 chiến dịch mô phỏng");

    // Nút trung gian 220***9900 có baseRiskScore=45 -> BFS 3-hop phải kéo lan truyền lên >= 75 & thấy nhiều chiến dịch
    const inv = investigateScamGraph({ query: "220***9900", maxHops: 3 });
    assert.equal(inv.matchedSeedNodeId, "ACC-MULE-HUB-01");
    assert.ok(inv.nodes.length >= 10, `Expected >= 10 linked nodes in 3-hop, got ${inv.nodes.length}`);
    assert.ok(inv.edges.length >= 10, `Expected >= 10 edges, got ${inv.edges.length}`);
    assert.ok(inv.propagatedRiskScore >= 75, `Expected propagatedRiskScore >= 75, got ${inv.propagatedRiskScore}`);
    assert.equal(inv.verdict, "BLOCK");
    assert.ok(inv.campaignNames.length >= 3, `Expected >= 3 cross-linked campaigns, got ${inv.campaignNames.length}`);
    return `seed=${inv.matchedSeedNodeId}, nodes=${inv.nodes.length}, edges=${inv.edges.length}, base=45 -> propagated=${inv.propagatedRiskScore}, campaigns=${inv.campaignNames.length}`;
  });

  // TEST 6: Xác thực Chrome Extension Manifest V3 hợp lệ 100% & đủ toàn bộ file
  await check("6. Chrome Extension MV3 Manifest & Asset Integrity Check", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const extDir = resolve(here, "../../chrome-extension");
    const requiredFiles = [
      "manifest.json",
      "background.js",
      "content.js",
      "popup.html",
      "popup.js",
      "styles.css",
      "test-phishing-page.html",
      "README.md",
    ];
    for (const f of requiredFiles) {
      assert.ok(existsSync(resolve(extDir, f)), `Missing Chrome extension file: ${f}`);
    }

    const manifest = JSON.parse(readFileSync(resolve(extDir, "manifest.json"), "utf8")) as {
      manifest_version: number;
      name: string;
      version: string;
      permissions: string[];
      host_permissions: string[];
      background: { service_worker: string };
      action: { default_popup: string };
      content_scripts: Array<{ matches: string[]; js: string[]; css: string[] }>;
    };

    assert.equal(manifest.manifest_version, 3, "Must be Manifest V3");
    assert.equal(manifest.version, "2.0.0", "Must be upgraded to v2.0.0");
    assert.ok(manifest.permissions.includes("contextMenus"), "Must request contextMenus");
    assert.ok(manifest.host_permissions.includes("http://localhost:4002/*"), "Must allow :4002");
    assert.ok(manifest.host_permissions.includes("http://localhost:4001/*"), "Must allow :4001");
    assert.equal(manifest.background.service_worker, "background.js");
    assert.equal(manifest.action.default_popup, "popup.html");
    assert.ok(manifest.content_scripts[0].js.includes("content.js"));
    assert.ok(manifest.content_scripts[0].css.includes("styles.css"));

    const contentJs = readFileSync(resolve(extDir, "content.js"), "utf8");
    assert.ok(contentJs.includes("chatgpt.com") && contentJs.includes("claude.ai") && contentJs.includes("gemini.google.com"), "Must protect ChatGPT/Claude/Gemini paste");

    return `MV3 v${manifest.version} valid (${manifest.name}), ${requiredFiles.length}/8 files + AI Paste Guard verified`;
  });

  // TEST 7: Crypto / Pig-Butchering / Web3 Wallet Drainer (approve MAX_UINT256, Seed Phrase, Thuế 20%)
  await check("7. Crypto Pig-Butchering, Seed Phrase & Web3 Drainer (MAX_UINT256)", () => {
    const drainer = analyzeCryptoScam({
      txDataHex:
        "0x095ea7b3000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeefffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      url: "https://binance-vip.top/airdrop-claim",
    });
    assert.equal(drainer.verdict, "BLOCK");
    assert.ok(drainer.riskScore >= 95);
    assert.equal(drainer.web3Inspection.unlimitedApprovalDetected, true);
    assert.equal(drainer.impersonatedExchange, "Binance");

    const seedTheft = analyzeCryptoScam({
      text: "Vui lòng gửi 12 từ khóa khôi phục (Seed Phrase) ví MetaMask để hỗ trợ mở băng tài khoản.",
    });
    assert.equal(seedTheft.verdict, "BLOCK");
    assert.equal(seedTheft.threatType, "SEED_PHRASE_PRIVATE_KEY_THEFT");
    assert.equal(seedTheft.web3Inspection.seedOrPrivateKeyExposure, true);

    const taxScam = analyzeCryptoScam({
      text: "Sàn okx-pro.xyz cam kết lãi 3%/ngày, bạn cần đóng thuế 20% mới cho rút tiền USDT!",
      claimedDailyReturnPct: 3,
    });
    assert.equal(taxScam.verdict, "BLOCK");
    assert.ok(taxScam.riskScore >= 85);
    assert.equal(taxScam.impersonatedExchange, "OKX");

    return `drainer=${drainer.riskScore}(MAX_UINT256), seedTheft=${seedTheft.riskScore}, tax20%=${taxScam.riskScore}(OKX spoof)`;
  });

  // TEST 8: TrustGuardSDK Signed Decision Token (SHA-256 Canonical JSON + Tamper Check)
  await check("8. TrustGuardSDK Signed Decision Token & Tamper Verification", () => {
    const sdk = TrustGuardSDK.init({
      apiBase: "http://localhost:4002",
      appId: "viettrust-digibank",
      signingKey: "TEST_SIGN_KEY_2026",
    });
    const token = sdk.createSignedDecisionToken({
      action: "PRE_TRANSFER",
      verdict: "BLOCK",
      riskScore: 98,
      riskLevel: "CRITICAL",
      coolingOffSec: 15,
      subjectDigest: "abc123",
    });
    assert.equal(token.signatureSha256.length, 64, "SHA-256 hex must be 64 chars");
    assert.equal(sdk.verifyDecisionToken(token), true, "Valid token must verify true");
    // Giả mạo hạ điểm rủi ro trong canonicalPayload -> chữ ký phải fail!
    const tampered = { ...token, canonicalPayload: token.canonicalPayload.replace("98", "0") };
    assert.equal(sdk.verifyDecisionToken(tampered), false, "Tampered token must fail verification");
    return `decisionId=${token.decisionId.slice(0, 8)}..., sha256=${token.signatureSha256.slice(0, 16)}..., verify=true, tamperReject=true`;
  });

  // TEST 9: Live HTTP Smoke Test GET /sdk/demo-bank, GET /sdk/trustguard.js & POST /api/v1/scam/analyze-crypto-scam
  await check("9. Live HTTP Smoke Test (/sdk/demo-bank, /sdk/trustguard.js, /analyze-crypto-scam)", async () => {
    const testPort = 4095;
    const here = dirname(fileURLToPath(import.meta.url));
    const entryPath = resolve(here, "../index.ts");
    const child = spawn(process.platform === "win32" ? "cmd.exe" : "npx", process.platform === "win32" ? ["/c", "npx", "tsx", entryPath] : ["tsx", entryPath], {
      env: { ...process.env, ANTI_SCAM_PORT: String(testPort) },
      stdio: "ignore",
    });

    try {
      // Chờ server mở cổng (tối đa 5 giây)
      let ready = false;
      for (let i = 0; i < 25; i++) {
        try {
          const h = await fetch(`http://localhost:${testPort}/health`);
          if (h.ok) {
            ready = true;
            break;
          }
        } catch {
          // retry
        }
        await new Promise((r) => setTimeout(r, 200));
      }
      assert.ok(ready, "Anti-Scam server did not start on ephemeral test port");

      const demoRes = await fetch(`http://localhost:${testPort}/sdk/demo-bank`);
      assert.equal(demoRes.status, 200);
      const demoHtml = await demoRes.text();
      assert.ok(demoHtml.includes("VietTrust Digibank") && demoHtml.includes("/sdk/trustguard.js"));

      const jsRes = await fetch(`http://localhost:${testPort}/sdk/trustguard.js`);
      assert.equal(jsRes.status, 200);
      const sdkJs = await jsRes.text();
      assert.ok(sdkJs.includes("TrustGuardSDK") && sdkJs.includes("onBeforeTransferConfirm"));

      const cryptoRes = await fetch(`http://localhost:${testPort}/api/v1/scam/analyze-crypto-scam`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          text: "Sàn binance-vip.top bắt đóng thuế 20% mới cho rút tiền USDT!",
          txMethodName: "setApprovalForAll",
        }),
      });
      assert.equal(cryptoRes.status, 200);
      const cryptoJson = (await cryptoRes.json()) as { success: boolean; data: { verdict: string; riskScore: number } };
      assert.equal(cryptoJson.success, true);
      assert.equal(cryptoJson.data.verdict, "BLOCK");

      // Kiểm thử TrustGuardSDK.preTransferGuard live vào server vừa bật!
      const liveSdk = TrustGuardSDK.init({ apiBase: `http://localhost:${testPort}`, appId: "viettrust-digibank" });
      const liveGuard = await liveSdk.preTransferGuard({
        amountVnd: 9_800_000,
        recipientAccount: "220***9900",
        recipientName: "CAN BO DIEU TRA",
        transferNote: "Chuyển tiền vào tài khoản tạm giữ giữ bí mật tuyệt đối",
      });
      assert.equal(liveGuard.verdict, "BLOCK");
      assert.equal(liveGuard.coolingOffSec, 15);
      assert.equal(liveSdk.verifyDecisionToken(liveGuard.decisionToken), true);

      return `/sdk/demo-bank=200, /sdk/trustguard.js=200, /analyze-crypto-scam=BLOCK(${cryptoJson.data.riskScore}), liveSDK=BLOCK(coolingOff=${liveGuard.coolingOffSec}s)`;
    } finally {
      child.kill("SIGKILL");
      if (process.platform === "win32" && child.pid) {
        spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
      }
    }
  });

  console.log("=== M3 HEAVY LAB — AUTOMATED FORENSICS, GRAPH & CHROME MV3 TEST SUITE ===");
  let passed = 0;
  for (const r of results) {
    const mark = r.pass ? "PASS" : "FAIL";
    if (r.pass) passed += 1;
    console.log(`[${mark}] ${r.name}\n       -> ${r.detail}`);
  }
  console.log(`=== SUMMARY: ${passed}/${results.length} PASSED ===`);

  if (passed !== results.length) {
    process.exit(1);
  }
}

runHeavyTestSuite().catch((err) => {
  console.error("Heavy test suite crashed:", err);
  process.exit(1);
});
