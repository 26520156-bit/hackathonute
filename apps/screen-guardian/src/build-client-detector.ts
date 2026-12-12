import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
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

/** Dashboard dùng lại nguyên bộ quét mặt của Screen Guardian. */
export const FACE_MODULE = { from: join(REPO, "apps/screen-guardian/public/face-biometric.js"), to: join(REPO, "apps/web-dashboard/public/face-biometric.js") };

if (process.argv[1]?.replace(/\\/g, "/").endsWith("build-client-detector.ts")) {
  const code = renderClientDetector();
  for (const target of DETECTOR_TARGETS) writeFileSync(target, code);
  copyFileSync(FACE_MODULE.from, FACE_MODULE.to);
  console.log(`Đã ghi ${DETECTOR_TARGETS.length} tệp pii-detector.js (${code.length} byte).`);
}
