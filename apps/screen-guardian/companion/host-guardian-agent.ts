import { hostname, loadavg, platform, release } from "node:os";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { maskSensitive, redactPiiForLlm } from "@hackathon/security-core";
import { createHostWatcher, startHostSampler, type HostSampler } from "./host-watcher";

/**
 * VietShield Opt-In Local Desktop / Host Companion Agent
 *
 * ZERO-STEALTH SECURITY DESIGN:
 * - Runs ONLY when explicitly launched by the workstation/server owner.
 * - Requires a short-lived 6-digit Pairing Code generated after ALLOW consent on Port 4012.
 * - Watches the active window title and clipboard on THIS machine only, and only after the owner types ALLOW.
 * - Sends data TYPES and masked previews. Raw clipboard text never leaves the process, is never printed or stored.
 * - Supports instant graceful disconnect via Ctrl+C (SIGINT) or Emergency Kill button on Web UI.
 *
 * Usage:
 *   npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=123456 --server=http://localhost:4012
 *   npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=123456 --allow   (bỏ câu hỏi ALLOW)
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
  console.log("  Theo Luật 91/2025/QH15 — Chỉ chạy khi chủ máy cấp phép ALLOW");
  console.log("========================================================================");
  console.log(`  Máy chủ kết nối : ${serverUrl}`);
  console.log(`  Tên thiết bị    : ${hostname()} (${platform()} ${release()})`);
  console.log("  Chính sách      : Chỉ gửi loại dữ liệu và bản đã che, không gửi nội dung clipboard.");
  console.log("========================================================================\n");

  // Có mã ghép nối vẫn phải đồng ý tại máy này: người tạo mã và người ngồi trước máy có thể khác nhau.
  const needsConsent = !demoOneShot && !process.argv.includes("--allow");
  if (needsConsent || !pairingCode) {
    const rl = createInterface({ input, output });
    try {
      console.log("Agent sẽ đọc: tên cửa sổ đang mở và nội dung clipboard của máy này, mỗi 1,5 giây.");
      console.log("Agent sẽ gửi: loại thông tin nhạy cảm và bản đã che, ví dụ CCCD 079***1234. Không gửi nội dung gốc.\n");
      const consentAnswer = !needsConsent ? "ALLOW" : await rl.question(
        "Bạn có ĐỒNG Ý kích hoạt giám sát bảo vệ tự nguyện trên máy này? (gõ ALLOW để tiếp tục): ",
      );
      if (consentAnswer.trim().toUpperCase() !== "ALLOW") {
        console.log("[DENIED] Đã hủy kích hoạt Host Companion Agent theo lựa chọn của bạn.");
        return;
      }
      if (!pairingCode) pairingCode = (await rl.question("Nhập mã ghép nối 6 chữ số từ Tab 4 Screen Guardian: ")).trim();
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
      agentVersion: "2.0.0",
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
    detectedTypes?: string[];
  }): Promise<boolean> => {
    // Local PII pre-redaction before network transmission
    const safeClipboard = payload.clipboardSample
      ? redactPiiForLlm(maskSensitive(payload.clipboardSample)).sanitizedText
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
        detectedTypes: payload.detectedTypes,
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

  let sampler: HostSampler | null = null;
  const watch = createHostWatcher((alert) => {
    const [what, advice] = {
      CLIPBOARD_PII_COPIED: [`Vừa sao chép: ${alert.clipboardSample}`, "Chỉ dán vào trang bạn tự gõ địa chỉ. Xong việc thì sao chép thứ khác để xóa clipboard."],
      PASTE_RISK_WINDOW: [`Sắp dán sang cửa sổ khác: ${alert.clipboardSample}`, "Chỉ dán vào trang bạn tự gõ địa chỉ."],
      SENSITIVE_LOGIN_WINDOW: ["Đang mở trang đăng nhập định danh hoặc ngân hàng", "Kiểm tra thanh địa chỉ. Không nhập theo lời người lạ gọi điện."],
      REMOTE_CONTROL_DURING_LOGIN: [`DỪNG LẠI. ${alert.clipboardSample} vừa chạy mà bạn đang mở trang đăng nhập`, "Tắt phần mềm điều khiển từ xa trước khi nhập bất cứ gì."],
    }[alert.category];
    console.log(`\n[CẢNH BÁO] ${what}\n           Cửa sổ: ${alert.windowTitle}\n           ${advice}\n`);
    void sendTelemetry(alert).catch(() => console.error("[MẤT KẾT NỐI] Cảnh báo chỉ hiện tại máy này."));
  });
  sampler = await startHostSampler(watch, () => console.error("[CẢNH BÁO] Không đọc được cửa sổ và clipboard nữa. Chạy lại agent để tiếp tục giám sát."));
  console.log(
    sampler
      ? "Đang giám sát cửa sổ và clipboard của máy này. Nhấn Ctrl+C để dừng ngay.\n"
      : "Máy này không có màn hình hoặc thiếu công cụ đọc clipboard (xclip, wl-paste), nên agent chỉ báo trạng thái hoạt động.\n",
  );
  const timer = setInterval(async () => {
    try {
      const ok = await sendTelemetry({
        category: "HOST_HEARTBEAT",
        windowTitle: "Active Session Protected (Opt-In)",
      });
      if (!ok) {
        sampler?.stop();
        clearInterval(timer);
        process.exit(0);
      }
    } catch (err) {
      console.error("[HEARTBEAT WARN]", err instanceof Error ? err.message : String(err));
    }
  }, 10_000);

  const shutdown = async () => {
    sampler?.stop();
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
