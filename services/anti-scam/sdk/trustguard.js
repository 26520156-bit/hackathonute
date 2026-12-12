/**
 * TrustGuard Embeddable Banking SDK v1.0 (Browser UMD Bundle)
 * Served directly at GET /sdk/trustguard.js on Port 4002.
 *
 * Token ký ở đây chỉ để chính trang này phát hiện bị sửa trong phiên. Core Banking không được tin nó:
 * ai mở trang cũng chạy được mã này. Máy chủ ngân hàng phải tự gọi API kiểm tra (xem trustguard-sdk.ts).
 */
(function (globalScope) {
  "use strict";

  function canonicalizeJson(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return "[" + value.map(canonicalizeJson).join(",") + "]";
    var keys = Object.keys(value).sort();
    return "{" + keys.map(function (k) { return JSON.stringify(k) + ":" + canonicalizeJson(value[k]); }).join(",") + "}";
  }

  function toHex(bytes) {
    return Array.from(bytes).map(function (x) { return x.toString(16).padStart(2, "0"); }).join("");
  }

  function sha256Hex(message) {
    return toHex(sha256Bytes(new TextEncoder().encode(message)));
  }

  function hmacSha256Hex(key, message) {
    var encoder = new TextEncoder();
    var rawKey = encoder.encode(key);
    var block = new Uint8Array(64);
    block.set(rawKey.length > 64 ? sha256Bytes(rawKey) : rawKey);
    var body = encoder.encode(message);
    var inner = new Uint8Array(64 + body.length);
    inner.set(block.map(function (b) { return b ^ 0x36; }));
    inner.set(body, 64);
    var outer = new Uint8Array(96);
    outer.set(block.map(function (b) { return b ^ 0x5c; }));
    outer.set(sha256Bytes(inner), 64);
    return toHex(sha256Bytes(outer));
  }

  function sha256Bytes(bytes) {
    var K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    var H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    var bitLen = bytes.length * 8;
    var paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    var padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    var view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    var W = new Uint32Array(64);
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i++) W[i] = view.getUint32(offset + i * 4, false);
      for (var j = 16; j < 64; j++) {
        var s0 = rotr(W[j - 15], 7) ^ rotr(W[j - 15], 18) ^ (W[j - 15] >>> 3);
        var s1 = rotr(W[j - 2], 17) ^ rotr(W[j - 2], 19) ^ (W[j - 2] >>> 10);
        W[j] = (W[j - 16] + s0 + W[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var t = 0; t < 64; t++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var outView = new DataView(out.buffer);
    H.forEach(function (word, i) { outView.setUint32(i * 4, word, false); });
    return out;
  }

  function toRiskLevel(score) {
    if (score >= 85) return "CRITICAL";
    if (score >= 60) return "HIGH";
    if (score >= 28) return "MEDIUM";
    return "LOW";
  }

  function TrustGuardClient(opts) {
    opts = opts || {};
    this.apiBase = (opts.apiBase || (typeof location !== "undefined" ? location.origin : "http://localhost:4002")).replace(/\/$/, "");
    this.appId = opts.appId || "viettrust-digibank";
    this.signingKey = toHex(crypto.getRandomValues(new Uint8Array(32)));
    this.coolingOffSeconds = opts.coolingOffSeconds || 15;
    this.timeoutMs = opts.timeoutMs || 4000;
  }

  TrustGuardClient.prototype.postJson = async function (path, body) {
    try {
      var res = await fetch(this.apiBase + path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: AbortSignal.timeout(this.timeoutMs),
        body: JSON.stringify(body)
      });
      if (!res.ok) return null;
      var json = await res.json();
      return json && json.success ? json.data : null;
    } catch (_) {
      return null;
    }
  };

  TrustGuardClient.prototype.createSignedDecisionToken = function (params) {
    var now = Date.now();
    var decisionId = (typeof crypto !== "undefined" && crypto.randomUUID)
      ? crypto.randomUUID()
      : "tg-" + now + "-" + Math.random().toString(16).slice(2, 10);
    var coreObj = {
      version: "TG-1.0",
      decisionId: decisionId,
      appId: this.appId,
      action: params.action,
      verdict: params.verdict,
      riskScore: params.riskScore,
      riskLevel: params.riskLevel,
      coolingOffSec: params.coolingOffSec,
      subjectDigest: params.subjectDigest,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 120000).toISOString()
    };
    var canonicalPayload = canonicalizeJson(coreObj);
    var signatureSha256 = hmacSha256Hex(this.signingKey, canonicalPayload);
    return Object.assign({}, coreObj, {
      canonicalPayload: canonicalPayload,
      signatureSha256: signatureSha256
    });
  };

  /** Các trường hiển thị phải khớp với phần đã ký, nếu không sửa token.verdict là qua mặt được. */
  TrustGuardClient.prototype.verifyDecisionToken = function (token) {
    if (!token || typeof token.canonicalPayload !== "string") return false;
    if (hmacSha256Hex(this.signingKey, token.canonicalPayload) !== token.signatureSha256) return false;
    var signed = JSON.parse(token.canonicalPayload);
    return Object.keys(signed).every(function (key) { return token[key] === signed[key]; }) && Date.now() < Date.parse(signed.expiresAt);
  };

  TrustGuardClient.prototype.preTransferGuard = async function (ctx) {
    var combinedText = [ctx.recipientName ? "Người nhận: " + ctx.recipientName : "", ctx.transferNote || ""].filter(Boolean).join(". ");
    var results = await Promise.all([
      combinedText ? this.postJson("/api/v1/scam/analyze-message", { text: combinedText, channel: "WEB" }) : null,
      ctx.recipientAccount ? this.postJson("/api/v1/scam/graph/investigate", { query: ctx.recipientAccount, maxHops: 3 }) : null,
      combinedText ? this.postJson("/api/v1/scam/analyze-crypto-scam", { text: combinedText }) : null
    ]);
    var msgData = results[0], graphData = results[1], cryptoData = results[2];

    var score = 0;
    var reasons = [];
    var matchedCampaigns = [];

    if (msgData && msgData.riskScore > 0) {
      score = Math.max(score, msgData.riskScore);
      reasons = reasons.concat((msgData.redFlags || []).slice(0, 3));
    }
    if (cryptoData && cryptoData.riskScore > 0) {
      score = Math.max(score, cryptoData.riskScore);
      reasons = reasons.concat((cryptoData.redFlags || []).slice(0, 2));
    }
    if (graphData && graphData.propagatedRiskScore > 0) {
      score = Math.max(score, graphData.propagatedRiskScore);
      matchedCampaigns = matchedCampaigns.concat(graphData.campaignNames || []);
      reasons = reasons.concat((graphData.investigationNotes || []).slice(0, 2));
    }
    if (ctx.amountVnd >= 9000000 && ctx.amountVnd < 10000000 && score >= 40) {
      score = Math.min(100, score + 12);
      reasons.push("Số tiền " + ctx.amountVnd.toLocaleString("vi-VN") + "đ sát ngưỡng 10 triệu — dấu hiệu chia nhỏ né sinh trắc học QĐ 2345/QĐ-NHNN.");
    }

    // Máy chủ không trả lời thì chưa biết gì về giao dịch, không được báo là an toàn.
    if ((combinedText && (!msgData || !cryptoData)) || (ctx.recipientAccount && !graphData)) {
      score = Math.max(score, 28);
      reasons.push("Chưa kiểm tra được đầy đủ vì không kết nối được TrustGuard. Hãy xác minh người nhận trước khi chuyển.");
    }

    var riskScore = Math.min(100, Math.max(0, Math.round(score)));
    var riskLevel = toRiskLevel(riskScore);
    var verdict = riskScore >= 80 ? "BLOCK" : riskScore >= 50 ? "HOLD_COOLING_OFF" : riskScore >= 28 ? "WARN" : "ALLOW";
    var coolingOffSec = riskScore >= 50 ? this.coolingOffSeconds : 0;

    var token = this.createSignedDecisionToken({
      action: "PRE_TRANSFER",
      verdict: verdict,
      riskScore: riskScore,
      riskLevel: riskLevel,
      coolingOffSec: coolingOffSec,
      subjectDigest: sha256Hex(canonicalizeJson({
        amountVnd: ctx.amountVnd,
        recipientAccount: ctx.recipientAccount,
        noteHash: sha256Hex(ctx.transferNote || "")
      }))
    });

    return {
      verdict: verdict,
      riskScore: riskScore,
      riskLevel: riskLevel,
      coolingOffSec: coolingOffSec,
      reasons: Array.from(new Set(reasons)),
      matchedCampaigns: matchedCampaigns,
      urgentAdvice: riskScore >= 50
        ? "LÁ CHẮN CHUYỂN KHOẢN ĐÃ KÍCH HOẠT: Tạm giữ 15 giây để kiểm chứng người nhận qua cuộc gọi thoại trực tiếp!"
        : riskScore >= 28
          ? "CẢNH BÁO: Hãy gọi điện xác minh người nhận trước khi chuyển."
          : "Chưa phát hiện kịch bản lừa đảo hay liên đới Mule Ring.",
      decisionToken: token
    };
  };

  TrustGuardClient.prototype.onBeforeTransferConfirm = async function (ctx, handlers) {
    handlers = handlers || {};
    var res = await this.preTransferGuard(ctx);
    if (res.verdict === "BLOCK" || res.verdict === "HOLD_COOLING_OFF") {
      if (handlers.onShieldTriggered) handlers.onShieldTriggered(res);
    } else {
      if (handlers.onApproved) handlers.onApproved(res);
    }
    return res;
  };

  TrustGuardClient.prototype.inspectReceipt = async function (payload) {
    var analysis = await this.postJson("/api/v1/scam/analyze-receipt-deep", payload);
    var score = analysis && typeof analysis.suspicionScore === "number" ? analysis.suspicionScore : 0;
    return {
      analysis: analysis,
      decisionToken: this.createSignedDecisionToken({
        action: "RECEIPT_INSPECT",
        verdict: score >= 55 ? "BLOCK" : score >= 25 || !analysis ? "WARN" : "ALLOW",
        riskScore: score,
        riskLevel: toRiskLevel(score),
        coolingOffSec: 0,
        subjectDigest: sha256Hex(String((payload && payload.fileName) || "receipt"))
      })
    };
  };

  TrustGuardClient.prototype.inspectVietQr = async function (qrPayload) {
    var analysis = await this.postJson("/api/v1/scam/inspect-vietqr", { qrPayload: qrPayload });
    var score = analysis && typeof analysis.riskScore === "number" ? analysis.riskScore : 0;
    return {
      analysis: analysis,
      decisionToken: this.createSignedDecisionToken({
        action: "VIETQR_INSPECT",
        verdict: score >= 60 ? "BLOCK" : score >= 28 || !analysis ? "WARN" : "ALLOW",
        riskScore: score,
        riskLevel: toRiskLevel(score),
        coolingOffSec: 0,
        subjectDigest: sha256Hex(String(qrPayload || ""))
      })
    };
  };

  globalScope.TrustGuardSDK = {
    init: function (opts) { return new TrustGuardClient(opts); },
    canonicalizeJson: canonicalizeJson,
    sha256Hex: sha256Hex
  };
})(typeof window !== "undefined" ? window : globalThis);
