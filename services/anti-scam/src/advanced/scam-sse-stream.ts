import type { IncomingMessage, ServerResponse } from "node:http";
import type { RiskLevel } from "@hackathon/contracts";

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

const clients = new Set<ServerResponse>();
const recentEvents: LiveScamEvent[] = [];

function writeSseFrame(res: ServerResponse, eventName: string, data: unknown, id?: string): boolean {
  if (res.writableEnded || res.destroyed) return false;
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
): void {
  res.writeHead(200, {
    ...secHeaders,
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });

  clients.add(res);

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
}

export function broadcastBlockedScamEvent(input: Omit<LiveScamEvent, "eventId" | "timestamp">): LiveScamEvent {
  const evt: LiveScamEvent = {
    eventId: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...input,
  };

  recentEvents.push(evt);
  if (recentEvents.length > MAX_RECENT_EVENTS) {
    recentEvents.shift();
  }

  for (const client of Array.from(clients)) {
    const ok = writeSseFrame(client, "scam_blocked", evt, evt.eventId);
    if (!ok) clients.delete(client);
  }

  return evt;
}

export function getSseClientCount(): number {
  return clients.size;
}
