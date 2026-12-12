import { readFileSync, renameSync } from "node:fs";
import { type AuditChainEntry, appendAuditEntry, sha256HexSync, verifyAuditChain } from "@hackathon/security-core";
import { writeFileAtomic } from "./atomic-file";
import { keyedSeal } from "./community-threat-registry";

/**
 * Nhật ký chuỗi băm SHA-256 lưu đĩa, có dấu niêm phong HMAC cho cả file.
 * Chuỗi băm bắt việc sửa một mắt xích; dấu niêm phong bắt thêm việc cắt đuôi hoặc tính lại cả chuỗi.
 * Không phát hiện được việc thay cả file bằng một bản cũ hợp lệ: cần neo mã băm mới nhất ở nơi khác.
 */
// shortcut: mỗi lần ghi lại cả file và chỉ dành cho một tiến trình, chuyển sang DB khi nhật ký lớn hoặc chạy nhiều instance.
export class SealedLog {
  readonly entries: AuditChainEntry[] = [];
  private file: string | null = null;
  private savePaused = false;

  constructor(
    private readonly label: string,
    private readonly name: string,
  ) {}

  append(eventKind: string, summary: AuditChainEntry["summary"], now: Date): AuditChainEntry {
    const entry = appendAuditEntry(this.entries.at(-1) ?? null, eventKind, summary, now.toISOString());
    this.entries.push(entry);
    this.save();
    return entry;
  }

  /** Nạp file đã có, kiểm chứng toàn vẹn rồi bật tự động lưu. */
  enable(file: string, now: Date): void {
    if (this.file !== null) return;
    this.file = file;

    let text: string | null = null;
    let brokenAt: number | null = null;
    try {
      text = readFileSync(file, "utf8");
      const loaded = JSON.parse(text).entries as AuditChainEntry[];
      const chain = verifyAuditChain(loaded);
      brokenAt = chain.brokenAt;
      this.entries.push(...loaded);
      // So cả file: bắt được cả trường lạ và khoảng trắng mà chuỗi băm không phủ tới.
      if (chain.ok && text === this.serialize()) return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      // Không đọc hoặc không phân tích được cũng là dấu hiệu bị sửa.
    }

    this.entries.length = 0;
    const evidence = `${file}.tampered-${now.getTime()}`;
    console.error(`[${this.name}] CẢNH BÁO: nhật ký đã bị sửa hoặc hỏng (mắt xích ${brokenAt ?? "không xác định"}). Giữ bản gốc tại ${evidence}`);
    try {
      renameSync(file, evidence);
    } catch (err) {
      this.savePaused = true;
      console.error(`[${this.name}] không tách được file bằng chứng (${(err as NodeJS.ErrnoException).code}), ngừng ghi nhật ký xuống đĩa để không đè mất nó.`);
    }
    this.append("AUDIT_TAMPER_DETECTED", { brokenAt: brokenAt ?? -1, fileSha256: sha256HexSync(text ?? "") }, now);
  }

  private serialize(): string {
    const entries = JSON.stringify(this.entries);
    return `{"seal":"${keyedSeal(this.label, entries)}","entries":${entries}}`;
  }

  private save(): void {
    if (this.file === null || this.savePaused) return;
    try {
      writeFileAtomic(this.file, this.serialize(), true);
    } catch (err) {
      console.warn(`[${this.name}] không lưu được nhật ký (${(err as NodeJS.ErrnoException).code}), mục mới chỉ còn trong RAM.`);
    }
  }
}
