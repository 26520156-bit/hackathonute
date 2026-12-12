import type { IncomingMessage, ServerResponse } from "node:http";
import type { RiskLevel } from "@hackathon/contracts";
import { redactPiiForLlm } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — REAL-TIME SERVER-SENT EVENTS (SSE) STREAM
 * Route: GET /api/v1/scam/stream
 * Đẩy cảnh báo thời gian thực mỗi khi Anti-Scam Engine (:4002) chặn một vụ lừa đảo
 * để Dashboard M4 hiển thị bản đồ & dòng sự kiện sống.
 */

export interface LiveScamEvent {
  eventId: string;
  timestamp: string;
  endpoint: string;
  category: string;
  verdict: string;
  riskScore: number;
  riskLevel: RiskLevel;
  summary: string;
  protectedAmountVnd: number;
  latencyMs: number;
}

const MAX_RECENT_EVENTS = 25;
const HEARTBEAT_INTERVAL_MS = 15_000;

const MAX_CLIENTS = 200;
// Dashboard M4 mở một luồng cho mỗi tab người dùng, tất cả từ cùng một địa chỉ.
const MAX_CLIENTS_PER_IP = 50;
/** Client đọc quá chậm thì dữ liệu dồn trong RAM của server: quá mức này là ngắt. */
const MAX_BUFFERED_BYTES = 256 * 1024;
const MAX_SUMMARY_CHARS = 300;

const clients = new Map<ServerResponse, string>();
const recentEvents: LiveScamEvent[] = [];

function writeSseFrame(res: ServerResponse, eventName: string, data: unknown, id?: string): boolean {
  if (res.writableEnded || res.destroyed) return false;
  if (res.writableLength > MAX_BUFFERED_BYTES) {
    res.destroy();
    return false;
  }
  try {
    let frame = "";
    if (id) frame += `id: ${id}\n`;
    frame += `event: ${eventName}\n`;
    frame += `data: ${JSON.stringify(data)}\n\n`;
    res.write(frame);
    return true;
  } catch {
    return false;
  }
}

export function attachSseClient(
  req: IncomingMessage,
  res: ServerResponse,
  secHeaders: Record<string, string>,
  clientIp: string,
): boolean {
  const fromSameIp = [...clients.values()].filter((ip) => ip === clientIp).length;
  if (clients.size >= MAX_CLIENTS || fromSameIp >= MAX_CLIENTS_PER_IP) return false;
  res.writeHead(200, {
    ...secHeaders,
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });

  clients.set(res, clientIp);

  writeSseFrame(res, "connected", {
    service: "anti-scam",
    owner: "M3-Quan",
    activeSubscribers: clients.size,
    recentCount: recentEvents.length,
    timestamp: new Date().toISOString(),
  });

  // Gửi ngay các vụ lừa đảo vừa chặn gần nhất để Dashboard M4 có dữ liệu tức thì
  if (recentEvents.length > 0) {
    writeSseFrame(res, "snapshot", { events: recentEvents });
  }

  const heartbeat = setInterval(() => {
    if (res.writableEnded || res.destroyed) {
      clearInterval(heartbeat);
      clients.delete(res);
      return;
    }
    try {
      res.write(`: heartbeat ${Date.now()}\n\n`);
    } catch {
      clearInterval(heartbeat);
      clients.delete(res);
    }
  }, HEARTBEAT_INTERVAL_MS);

  const cleanup = () => {
    clearInterval(heartbeat);
    clients.delete(res);
  };

  req.on("close", cleanup);
  res.on("close", cleanup);
  res.on("error", cleanup);
  return true;
}

export function broadcastBlockedScamEvent(input: Omit<LiveScamEvent, "eventId" | "timestamp">): LiveScamEvent {
  const evt: LiveScamEvent = {
    eventId: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...input,
    // Ai cũng nghe được luồng này, còn câu tóm tắt có thể trích lại tên tệp hoặc nội dung người dùng gửi.
    summary: redactPiiForLlm(input.summary.slice(0, MAX_SUMMARY_CHARS)).sanitizedText,
  };

  recentEvents.push(evt);
  if (recentEvents.length > MAX_RECENT_EVENTS) {
    recentEvents.shift();
  }

  for (const client of [...clients.keys()]) {
    const ok = writeSseFrame(client, "scam_blocked", evt, evt.eventId);
    if (!ok) clients.delete(client);
  }

  return evt;
}

export function getSseClientCount(): number {
  return clients.size;
}
