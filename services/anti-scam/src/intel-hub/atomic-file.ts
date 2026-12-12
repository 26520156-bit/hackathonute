import { mkdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

/** Ghi file tạm rồi đổi tên: tắt server giữa chừng không làm hỏng bản đang có. Ném lỗi nếu không ghi được. */
export function writeFileAtomic(file: string, text: string, createDir = false): void {
  const target =
    process.env.VERCEL === "1" && !file.startsWith(tmpdir())
      ? join(tmpdir(), "trustshield-vercel-cache", "intel-hub", basename(file))
      : file;
  const needDir = createDir || target !== file;
  const tempFile = `${target}.${process.pid}.tmp`;
  try {
    if (needDir) mkdirSync(dirname(target), { recursive: true });
    writeFileSync(tempFile, text);
    renameSync(tempFile, target);
  } catch (err) {
    try {
      rmSync(tempFile, { force: true });
    } catch {
      // File tạm không xóa được cũng không ảnh hưởng dữ liệu.
    }
    throw err;
  }
}
