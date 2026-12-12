import { copyFileSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";
import { transformSync } from "esbuild";

/**
 * Sinh `pii-detector.js` cho trình duyệt từ shared/security-core/src/pii-detector.ts và chép `face-biometric.js` sang dashboard.
 * Chạy: npm --workspace=@hackathon/screen-guardian run build:detector
 * Self-test so tệp sinh ra với nguồn, nên quên chạy lệnh này thì kiểm thử báo lỗi.
 */
const REPO = join(fileURLToPath(new URL(".", import.meta.url)), "../../..");
export const DETECTOR_TARGETS = [
  "apps/web-dashboard/public/pii-detector.js",
  "apps/screen-guardian/public/pii-detector.js",
  "services/anti-scam/chrome-extension/pii-detector.js",
].map((path) => join(REPO, path));

export function renderClientDetector(): string {
  const source = readFileSync(join(REPO, "shared/security-core/src/pii-detector.ts"), "utf8").replace(/\r\n/g, "\n");
  const { code } = transformSync(source, { loader: "ts", format: "iife", globalName: "PiiDetector", target: "es2022", charset: "utf8" });
  return `// Tệp sinh tự động từ shared/security-core/src/pii-detector.ts. Đừng sửa tay.\n// Dựng lại: npm --workspace=@hackathon/screen-guardian run build:detector\n${code}`;
}

/** Khóa AI dùng chung: các app con chạy riêng vẫn cần tệp này nên giữ một bản chép. */
export const KEY_SYNC = {
  from: join(REPO, "apps/web-dashboard/public/ai-key-sync.js"),
  to: ["apps/screen-guardian", "apps/ai-security-assistant", "services/live-voice-job-guard"].map((app) => join(REPO, app, "public/ai-key-sync.js")),
};

/** Dashboard dùng lại nguyên bộ quét mặt của Screen Guardian. */
export const FACE_MODULE = { from: join(REPO, "apps/screen-guardian/public/face-biometric.js"), to: join(REPO, "apps/web-dashboard/public/face-biometric.js") };

/** Canh Google Meet dùng lại cảnh báo xuyên thẻ và nhịp hẹn giờ của Screen Guardian. */
export const CALL_MODULES = ["screen-alerts.js", "scan-timer.js"].map((file) => ({ from: join(REPO, "apps/screen-guardian/public", file), to: join(REPO, "services/live-voice-job-guard/public", file) }));

const EXTENSION_DIR = join(REPO, "services/anti-scam/chrome-extension");
export const EXTENSION_ZIP = join(REPO, "apps/screen-guardian/public/trustshield-extension.zip");

/** Đóng gói tiện ích để người dùng tải về. Không nén và ghim ngày cố định, nên cùng nội dung luôn ra cùng một tệp. */
export function renderExtensionZip(): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const file of readdirSync(EXTENSION_DIR).filter((name) => name !== "README.md").sort()) {
    const name = Buffer.from(`trustshield-extension/${file}`);
    const data = Buffer.from(readFileSync(join(EXTENSION_DIR, file), "utf8").replace(/\r\n/g, "\n"));
    const header = Buffer.alloc(26);
    header.writeUInt16LE(20, 0);
    header.writeUInt16LE(0x0800, 2); // tên tệp UTF-8
    header.writeUInt16LE(0x5c21, 8); // 01/01/2026
    header.writeUInt32LE(crc32(data), 10);
    header.writeUInt32LE(data.length, 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt16LE(name.length, 22);
    locals.push(Buffer.from([0x50, 0x4b, 3, 4]), header, name, data);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    centrals.push(Buffer.from([0x50, 0x4b, 1, 2, 20, 0]), header, tail, name);
    offset += 30 + name.length + data.length;
  }
  const central = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.set([0x50, 0x4b, 5, 6]);
  end.writeUInt16LE(locals.length / 4, 8);
  end.writeUInt16LE(locals.length / 4, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, central, end]);
}

if (process.argv[1]?.replace(/\\/g, "/").endsWith("build-client-detector.ts")) {
  const code = renderClientDetector();
  for (const target of DETECTOR_TARGETS) writeFileSync(target, code);
  copyFileSync(FACE_MODULE.from, FACE_MODULE.to);
  for (const { from, to } of CALL_MODULES) copyFileSync(from, to);
  for (const to of KEY_SYNC.to) copyFileSync(KEY_SYNC.from, to);
  writeFileSync(EXTENSION_ZIP, renderExtensionZip());
  console.log(`Đã ghi ${DETECTOR_TARGETS.length} tệp pii-detector.js (${code.length} byte).`);
}
