import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Nơi giữ mọi trạng thái của M3. Đặt ANTI_SCAM_STATE_DIR khi container chỉ đọc, hoặc khi test không được đụng dữ liệu thật.
 * Vercel chỉ cho ghi vào thư mục tạm, nên ở đó PIN và khóa khẩn cấp mất khi máy ảo bị thu hồi.
 */
const customStateDir =
  process.env.ANTI_SCAM_STATE_DIR?.trim() ||
  (process.env.VERCEL === "1" ? join(tmpdir(), "trustshield-vercel-cache", "intel-hub") : "");
export const STATE_DIR = customStateDir ? resolve(customStateDir) : fileURLToPath(new URL("../../.cache", import.meta.url));
export const THREAT_CACHE_FILE = customStateDir
  ? join(STATE_DIR, ".local-threat-cache.json")
  : fileURLToPath(new URL("../../.local-threat-cache.json", import.meta.url));

/** Khóa nằm trong .cache/ (đã gitignore), kể cả khi file dữ liệu nằm ngoài. */
const lockPathOf = (file: string) => {
  const dir = dirname(file);
  return join(basename(dir) === ".cache" ? dir : join(dir, ".cache"), ".writer.lock");
};

function isRunning(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM"; // có tiến trình đó nhưng thuộc người dùng khác
  }
}

const readOwner = (lock: string): number => {
  try {
    return Number(readFileSync(lock, "utf8"));
  } catch {
    return 0;
  }
};

const releasedOnExit = new Set<string>();

/**
 * Mỗi thư mục trạng thái chỉ có một tiến trình được ghi. Trạng thái nằm trong RAM và ghi lại cả file, nên hai
 * tiến trình cùng ghi sẽ xóa mất khóa khẩn cấp hoặc PIN của nhau mà không báo lỗi.
 * Kiểm tra lại ở mỗi lần ghi: hai tiến trình cùng giành một khóa cũ thì bên thua nhận ra ngay lần ghi kế tiếp.
 */
function claimWriter(lock: string): void {
  for (let attempt = 0; attempt < 2; attempt++) {
    const owner = readOwner(lock);
    if (owner === process.pid) return;
    if (isRunning(owner)) break;
    rmSync(lock, { force: true }); // chủ cũ đã tắt đột ngột
    mkdirSync(dirname(lock), { recursive: true });
    try {
      writeFileSync(lock, String(process.pid), { flag: "wx" });
      if (!releasedOnExit.has(lock)) {
        releasedOnExit.add(lock);
        process.once("exit", () => {
          if (readOwner(lock) === process.pid) rmSync(lock, { force: true });
        });
      }
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
  }
  throw Object.assign(new Error(`Thư mục trạng thái đang do tiến trình khác ghi (${lock}).`), { code: "ELOCKED" });
}

/** Ghi file tạm rồi đổi tên: tắt server giữa chừng không làm hỏng bản đang có. Ném lỗi nếu không ghi được. */
export function writeFileAtomic(file: string, text: string, createDir = false): void {
  const tempFile = `${file}.${process.pid}.tmp`;
  try {
    if (createDir) mkdirSync(dirname(file), { recursive: true });
    claimWriter(lockPathOf(file));
    writeFileSync(tempFile, text, { mode: 0o600 });
    renameSync(tempFile, file);
  } catch (err) {
    try {
      rmSync(tempFile, { force: true });
    } catch {
      // File tạm không xóa được cũng không ảnh hưởng dữ liệu.
    }
    throw err;
  }
}
