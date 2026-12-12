import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import { SENSITIVE_LABEL_VI, detectSensitive, foldVietnamese, maskSensitive, redactPiiForLlm } from "@hackathon/security-core";

/**
 * Theo dõi cửa sổ đang mở và clipboard trên chính máy này, sau khi chủ máy gõ ALLOW.
 *
 * Nội dung clipboard chỉ nằm trong bộ nhớ tiến trình: không ghi đĩa, không in ra màn hình, không gửi đi.
 * Thứ duy nhất rời khỏi máy là LOẠI dữ liệu đã nhận ra và bản đã che ký tự giữa.
 */

export interface HostSample {
  windowTitle: string;
  clipboard: string;
}

export interface HostAlert {
  category: "CLIPBOARD_PII_COPIED" | "PASTE_RISK_WINDOW" | "SENSITIVE_LOGIN_WINDOW" | "REMOTE_CONTROL_DURING_LOGIN";
  windowTitle: string;
  clipboardSample: string;
  detectedTypes: string[];
}

const safeText = (text: string) => redactPiiForLlm(maskSensitive(text)).sanitizedText.slice(0, 160);

const LOGIN_WINDOW = /vneid|dinh danh|dich vu cong|bo cong an|(?:dang nhap|login|sign in|xac thuc|smart ?otp).*(?:bank|ngan hang|vietcom|techcom|vietin|bidv|agri|mb|acb|tpb|momo|the)|(?:bank|ngan hang|vietcom|techcom|vietin|bidv|agri|momo).*(?:dang nhap|login|sign in|xac thuc|digibank|ibanking)/;
const REMOTE_APP = /ultraviewer|teamviewer|anydesk|rustdesk|chrome remote desktop|quick assist|supremo/;
const REMOTE_WINDOW_MS = 15 * 60_000;

/**
 * Báo bốn lúc: vừa sao chép thông tin nhạy cảm; chuyển sang cửa sổ khác mà clipboard vẫn còn nó;
 * mở trang đăng nhập định danh hoặc ngân hàng; và mở trang đó trong lúc phần mềm điều khiển từ xa vừa chạy.
 * Mỗi trường hợp báo một lần cho mỗi cửa sổ, nên để yên thì không bị nhắc liên tục.
 */
export function createHostWatcher(onAlert: (alert: HostAlert) => void): (sample: HostSample, now?: number) => void {
  let clipHash = "";
  let summary: { types: string[]; masked: string } | null = null;
  let warnedWindows = new Set<string>();
  const seenLogins = new Set<string>();
  let remoteApp = { name: "", at: 0 };

  return ({ windowTitle, clipboard }, now = Date.now()) => {
    const title = safeText(windowTitle || "(không rõ cửa sổ)");
    const folded = foldVietnamese(windowTitle);
    const remote = REMOTE_APP.exec(folded)?.[0];
    if (remote) remoteApp = { name: remote, at: now };
    else if (LOGIN_WINDOW.test(folded)) {
      const underControl = remoteApp.at > 0 && now - remoteApp.at < REMOTE_WINDOW_MS;
      const id = `${underControl}:${title}`;
      if (!seenLogins.has(id)) {
        seenLogins.add(id);
        onAlert({ category: underControl ? "REMOTE_CONTROL_DURING_LOGIN" : "SENSITIVE_LOGIN_WINDOW", windowTitle: title, clipboardSample: underControl ? `Phần mềm điều khiển từ xa: ${remoteApp.name}` : "", detectedTypes: [] });
      }
    }
    const hash = createHash("sha256").update(clipboard).digest("hex");
    if (hash !== clipHash) {
      clipHash = hash;
      const hits = clipboard ? detectSensitive(clipboard) : [];
      summary = hits.length ? { types: hits.map((h) => h.kind), masked: hits.map((h) => `${SENSITIVE_LABEL_VI[h.kind]} ${h.masked}`).join("; ") } : null;
      warnedWindows = new Set([title]);
      if (summary) onAlert({ category: "CLIPBOARD_PII_COPIED", windowTitle: title, clipboardSample: summary.masked, detectedTypes: summary.types });
      return;
    }
    if (summary && !warnedWindows.has(title)) {
      warnedWindows.add(title);
      onAlert({ category: "PASTE_RISK_WINDOW", windowTitle: title, clipboardSample: summary.masked, detectedTypes: summary.types });
    }
  };
}

const POLL_MS = 1_500;

// Một tiến trình PowerShell chạy suốt, thay vì mở lại mỗi lần đọc. -STA vì Windows chỉ cho luồng STA đọc clipboard.
const WINDOWS_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
Add-Type -Namespace VietShield -Name Win -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);'
while ($true) {
  $b = New-Object System.Text.StringBuilder 512
  [void][VietShield.Win]::GetWindowText([VietShield.Win]::GetForegroundWindow(), $b, 512)
  $c = Get-Clipboard -Raw
  if ($c -and $c.Length -gt 4000) { $c = $c.Substring(0, 4000) }
  [Console]::Out.WriteLine((ConvertTo-Json -Compress @{ windowTitle = $b.ToString(); clipboard = [string]$c }))
  Start-Sleep -Milliseconds ${POLL_MS}
}`;

const run = (file: string, args: string[]) =>
  new Promise<string | null>((resolve) => execFile(file, args, { timeout: 1_200, maxBuffer: 256 * 1024 }, (err, stdout) => resolve(err ? null : stdout)));

export interface HostSampler {
  stop(): void;
}

/** Trả null khi hệ điều hành không cho đọc, ví dụ máy chủ Linux không có màn hình. */
export async function startHostSampler(onSample: (sample: HostSample) => void, onLost: () => void): Promise<HostSampler | null> {
  if (process.platform === "win32") {
    const child = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-STA", "-Command", WINDOWS_SCRIPT], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    let stopped = false;
    child.on("error", () => !stopped && onLost());
    child.on("exit", () => !stopped && onLost());
    createInterface({ input: child.stdout }).on("line", (line) => {
      try {
        const data = JSON.parse(line) as Partial<HostSample>;
        onSample({ windowTitle: String(data.windowTitle ?? ""), clipboard: String(data.clipboard ?? "") });
      } catch {
        // Dòng hỏng thì đợi nhịp sau.
      }
    });
    return {
      stop() {
        stopped = true;
        child.kill();
      },
    };
  }

  const readers: Array<[title: [string, string[]], clipboard: [string, string[]]]> =
    process.platform === "darwin"
      ? [[["osascript", ["-e", 'tell application "System Events" to get name of first process whose frontmost is true']], ["pbpaste", []]]]
      : [
          [["xdotool", ["getactivewindow", "getwindowname"]], ["xclip", ["-selection", "clipboard", "-o"]]],
          [["xdotool", ["getactivewindow", "getwindowname"]], ["wl-paste", ["--no-newline"]]],
        ];
  for (const [title, clip] of readers) {
    if ((await run(clip[0], clip[1])) === null) continue;
    const timer = setInterval(async () => {
      const [windowTitle, clipboard] = await Promise.all([run(...title), run(...clip)]);
      onSample({ windowTitle: (windowTitle ?? "").trim(), clipboard: (clipboard ?? "").slice(0, 4000) });
    }, POLL_MS);
    return { stop: () => clearInterval(timer) };
  }
  return null;
}
