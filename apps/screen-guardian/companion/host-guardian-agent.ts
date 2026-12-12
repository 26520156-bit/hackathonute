import { hostname, loadavg, platform, release } from "node:os";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { redactPiiForLlm } from "@hackathon/security-core";

/**
 * VietShield Opt-In Local Desktop / Host Companion Agent
 *
 * ZERO-STEALTH SECURITY DESIGN:
 * - Runs ONLY when explicitly launched by the workstation/server owner.
 * - Requires a short-lived 6-digit Pairing Code generated after ALLOW consent on Port 4012.
 * - Redacts all sensitive PII locally BEFORE ever transmitting alerts to the dashboard.
 * - Supports instant graceful disconnect via Ctrl+C (SIGINT) or Emergency Kill button on Web UI.
 *
 * Usage:
 *   npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=123456 --server=http://localhost:4012
 *   npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=123456 --demo
 */

function parseArg(prefix: string): string | null {
  const found = process.argv.find((arg) => arg.startsWith(prefix));
  return found ? found.slice(prefix.length).trim() : null;
}

async function runHostCompanionAgent(): Promise<void> {
  const serverUrl = (parseArg("--server=") || process.env.SCREEN_GUARDIAN_URL || "http://localhost:4012").replace(
    /\/+$/,
    "",
  );
  let pairingCode = parseArg("--code=") || "";
  const demoOneShot = process.argv.includes("--demo");

  console.log("========================================================================");
  console.log("  VIETSHIELD HOST COMPANION AGENT (OPT-IN / ZERO-STEALTH MODE)");
  console.log("  Tuân thủ Nghị định 13/2023/NĐ-CP — Chỉ chạy khi chủ máy cấp phép ALLOW");
  console.log("========================================================================");
  console.log(`  Máy chủ kết nối : ${serverUrl}`);
  console.log(`  Tên thiết bị    : ${hostname()} (${platform()} ${release()})`);
  console.log("  Chính sách      : Mọi PII trên clipboard được ẩn danh cục bộ trước khi gửi.");
  console.log("========================================================================\n");

  if (!pairingCode) {
    const rl = createInterface({ input, output });
    try {
      const consentAnswer = await rl.question(
        "Bạn có ĐỒNG Ý kích hoạt giám sát bảo vệ tự nguyện trên máy này? (gõ ALLOW để tiếp tục): ",
      );
      if (consentAnswer.trim().toUpperCase() !== "ALLOW") {
        console.log("[DENIED] Đã hủy kích hoạt Host Companion Agent theo lựa chọn của bạn.");
        return;
      }
      pairingCode = (await rl.question("Nhập mã ghép nối 6 chữ số từ Tab 4 Screen Guardian: ")).trim();
    } finally {
      rl.close();
    }
  }

  if (!/^\d{6}$/.test(pairingCode)) {
    console.error("[ERROR] Mã ghép nối phải gồm đúng 6 chữ số.");
    process.exitCode = 1;
    return;
  }

  // 1. Pair using 6-digit pairing code
  const pairRes = await fetch(`${serverUrl}/api/v1/guardian/host/pair`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      pairingCode,
      hostName: hostname(),
      platform: `${platform()}-${release()}`,
      agentVersion: "1.0.0",
    }),
  });
  const pairJson = (await pairRes.json()) as Record<string, unknown>;
  if (!pairRes.ok || !pairJson.success) {
    console.error("[PAIRING FAILED]", JSON.stringify(pairJson));
    process.exitCode = 1;
    return;
  }

  const agentId = String(pairJson.agentId);
  const agentToken = String(pairJson.agentToken);
  console.log(`[CONNECTED] Đã ghép nối thành công! agentId=${agentId}`);
  console.log(`[AUDIT] SHA-256=${String(pairJson.auditHash ?? "").slice(0, 24)}...`);

  const sendTelemetry = async (payload: {
    category: string;
    windowTitle: string;
    url?: string;
    clipboardSample?: string;
  }): Promise<boolean> => {
    // Local PII pre-redaction before network transmission
    const safeClipboard = payload.clipboardSample
      ? redactPiiForLlm(payload.clipboardSample).sanitizedText
      : undefined;
    const cpuLoadPercent = Math.min(100, Math.round((loadavg()[0] || 0.2) * 10));

    const res = await fetch(`${serverUrl}/api/v1/guardian/host/telemetry`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-agent-token": agentToken,
      },
      body: JSON.stringify({
        category: payload.category,
        windowTitle: payload.windowTitle,
        url: payload.url,
        clipboardSample: safeClipboard,
        cpuLoadPercent,
      }),
    });

    if (res.status === 401 || res.status === 403) {
      console.log("[DISCONNECTED] Chủ máy đã bấm Ngắt kết nối khẩn cấp hoặc thu hồi quyền từ Web UI. Dừng agent!");
      return false;
    }

    const data = (await res.json()) as Record<string, unknown>;
    console.log(
      `[TELEMETRY] category=${payload.category} severity=${String(data.severity)} pii=${String(data.piiDetected)}`,
    );
    return true;
  };

  // Send initial healthy heartbeat
  const alive = await sendTelemetry({
    category: "HOST_HEARTBEAT",
    windowTitle: "Workstation Security Status: Healthy",
  });
  if (!alive) return;

  if (demoOneShot) {
    // Demonstrate safe PII-redacted phishing window detection then disconnect cleanly
    await sendTelemetry({
      category: "SUSPICIOUS_LOGIN_GUARD",
      windowTitle: "Đăng nhập Vietcombamk Xác Thực Sinh Trắc (Mô phỏng)",
      url: "https://vietcombamk-verify.top/login",
      clipboardSample: "CCCD 079000000101 SĐT 0600000101 (Dữ liệu mô phỏng)",
    });
    console.log("[DEMO DONE] Hoàn tất chế độ kiểm thử 1 lần.");
    return;
  }

  console.log("Đang giám sát heartbeat định kỳ mỗi 10 giây. Nhấn Ctrl+C để ngắt kết nối ngay lập tức.\n");
  const timer = setInterval(async () => {
    try {
      const ok = await sendTelemetry({
        category: "HOST_HEARTBEAT",
        windowTitle: "Active Session Protected (Opt-In)",
      });
      if (!ok) {
        clearInterval(timer);
        process.exit(0);
      }
    } catch (err) {
      console.error("[HEARTBEAT WARN]", err instanceof Error ? err.message : String(err));
    }
  }, 10_000);

  const shutdown = async () => {
    clearInterval(timer);
    console.log("\n[SHUTDOWN] Đang gửi lệnh ngắt kết nối an toàn về Screen Guardian...");
    try {
      await fetch(`${serverUrl}/api/v1/guardian/host/disconnect`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ agentId, reason: "Owner pressed Ctrl+C" }),
      });
    } catch {
      // ignore offline shutdown error
    }
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

runHostCompanionAgent().catch((err) => {
  console.error("[AGENT FATAL]", err);
  process.exit(1);
});
