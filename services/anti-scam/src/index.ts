import { createServer } from "node:http";
import type {
  ApiEnvelope,
  PhishingUrlAnalyzeRequest,
  PhishingUrlAnalyzeResponse,
  ReceiptForensicsRequest,
  ReceiptForensicsResponse,
  ScamMessageAnalyzeRequest,
  ScamMessageAnalyzeResponse,
} from "@hackathon/contracts";
import {
  analyzeScamMessageBaseline,
  buildCorsAndSecurityHeaders,
  inspectPhishingUrl,
  scanReceiptMetadataForensics,
} from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — ANTI-SCAM SERVICE (Port 4002)
 * 1. POST /api/v1/scam/analyze-message : Phân tích SMS/Zalo/Voice lừa đảo
 * 2. POST /api/v1/scam/analyze-url     : Bắt link Phishing, Typosquatting ngân hàng VN & file .APK
 * 3. POST /api/v1/scam/analyze-receipt : Soi ảnh biên lai chuyển khoản giả (EXIF/ELA + Vision OCR)
 */

const PORT = Number(process.env.ANTI_SCAM_PORT || 4002);

const server = createServer(async (req, res) => {
  const started = performance.now();
  const secHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
  if (req.method === "OPTIONS") {
    res.writeHead(204, secHeaders).end();
    return;
  }
  const sendJson = <T>(status: number, payload: ApiEnvelope<T>) => {
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", ...secHeaders });
    res.end(JSON.stringify(payload));
  };

  if (req.method === "GET" && req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, service: "anti-scam", owner: "M3-Quan" }));
    return;
  }

  let rawBody = "";
  for await (const chunk of req) rawBody += chunk;

  if (req.method === "POST" && req.url === "/api/v1/scam/analyze-message") {
    const body = JSON.parse(rawBody || "{}") as ScamMessageAnalyzeRequest;
    const data: ScamMessageAnalyzeResponse = analyzeScamMessageBaseline(body.text ?? "");
    sendJson(200, {
      success: true,
      data,
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  if (req.method === "POST" && req.url === "/api/v1/scam/analyze-url") {
    const body = JSON.parse(rawBody || "{}") as PhishingUrlAnalyzeRequest;
    const data: PhishingUrlAnalyzeResponse = inspectPhishingUrl(body.urlOrText ?? "");
    sendJson(200, {
      success: true,
      data,
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  if (req.method === "POST" && req.url === "/api/v1/scam/analyze-receipt") {
    const body = JSON.parse(rawBody || "{}") as ReceiptForensicsRequest;
    const cleanB64 = (body.imageBase64 ?? "").replace(/^data:[^;]+;base64,/, "");
    const rawBytes = Uint8Array.from(Buffer.from(cleanB64, "base64"));
    const metaCheck = scanReceiptMetadataForensics({
      fileName: body.fileName ?? "receipt.jpg",
      rawBytes,
      noteText: body.noteText,
    });

    const data: ReceiptForensicsResponse = {
      ...metaCheck,
      ocrExtracted: {
        bankName: null,
        amountVnd: body.claimedAmountVnd ?? null,
        transactionRef: null,
        recipientAccountMasked: null,
      },
    };

    sendJson(200, {
      success: true,
      data,
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  res.writeHead(404).end("Not Found");
});

server.listen(PORT, () => {
  console.log(`[M3 - Anti-Scam] Listening on http://localhost:${PORT}`);
});
