import { mkdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/** Ghi file tạm rồi đổi tên: tắt server giữa chừng không làm hỏng bản đang có. Ném lỗi nếu không ghi được. */
export function writeFileAtomic(file: string, text: string, createDir = false): void {
  const tempFile = `${file}.${process.pid}.tmp`;
  try {
    if (createDir) mkdirSync(dirname(file), { recursive: true });
    writeFileSync(tempFile, text);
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
