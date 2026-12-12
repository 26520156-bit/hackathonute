import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { canonicalJson } from "@hackathon/security-core";
import { IntelInputError } from "./community-threat-registry";
import { getGuardianAuditChain } from "./guardian-escrow";
import { SealedLog } from "./sealed-log";

/**
 * Công chứng lô bằng chứng bằng cây Merkle theo RFC 6962 (mục 2.1), kiểm chứng theo RFC 9162 (mục 2.1.3.2).
 * Lá = SHA-256(0x00 || dữ liệu), nút trong = SHA-256(0x01 || trái || phải): nút trong không thể đóng giả lá.
 *
 * Mỗi hồ sơ có salt ngẫu nhiên nằm trong dữ liệu lá. auditPath chứa mã băm của hồ sơ bên cạnh, nên nếu
 * không có salt thì người cầm bằng chứng có thể đoán nội dung hồ sơ đó (số tiền, STK) rồi băm thử.
 */

const MAX_RECORDS = 512;
const HEX64 = /^[0-9a-f]{64}$/;

const sha256 = (...parts: Uint8Array[]) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
};
const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

export const merkleLeafHash = (data: Uint8Array): Buffer => sha256(LEAF_PREFIX, data);
const nodeHash = (left: Uint8Array, right: Uint8Array): Buffer => sha256(NODE_PREFIX, left, right);

/** Lũy thừa 2 lớn nhất nhỏ hơn n (n >= 2). */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH(D[n]) và PATH(m, D[n]) của RFC 6962 cho mọi lá trong một lượt; auditPath xếp từ dưới lên. */
export function buildMerkleTree(leafHashes: readonly Buffer[]): { root: Buffer; auditPaths: Buffer[][] } {
  if (leafHashes.length === 0) return { root: sha256(), auditPaths: [] };
  if (leafHashes.length === 1) return { root: leafHashes[0], auditPaths: [[]] };
  const k = splitPoint(leafHashes.length);
  const left = buildMerkleTree(leafHashes.slice(0, k));
  const right = buildMerkleTree(leafHashes.slice(k));
  for (const path of left.auditPaths) path.push(right.root);
  for (const path of right.auditPaths) path.push(left.root);
  return { root: nodeHash(left.root, right.root), auditPaths: [...left.auditPaths, ...right.auditPaths] };
}

/**
 * Nhận dữ liệu lá chứ không nhận mã băm lá: nếu cho truyền thẳng mã băm thì tiền tố 0x00 mất tác dụng
 * và nút trong lại đóng giả lá được.
 */
export function verifyInclusion(
  leafData: Uint8Array,
  leafIndex: number,
  treeSize: number,
  auditPath: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) return false;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let hash = merkleLeafHash(leafData);
  for (const sibling of auditPath) {
    if (sn === 0 || sibling.length !== 32) return false;
    if (fn % 2 === 1 || fn === sn) {
      hash = nodeHash(sibling, hash);
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      hash = nodeHash(hash, sibling);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && hash.equals(root);
}

export interface SealBatchRequest {
  /** Các hồ sơ JSON bất kỳ. Hub không lưu và không trả lại nội dung. */
  records?: unknown[];
  /** GUARDIAN_DECISIONS: niêm phong mã băm của toàn bộ nhật ký quyết định giám hộ hiện có. */
  source?: "RECORDS" | "GUARDIAN_DECISIONS";
}

export interface InclusionProof {
  leafIndex: number;
  treeSize: number;
  salt: string;
  auditPath: string[];
  merkleRoot: string;
  /** Chỉ có khi source = GUARDIAN_DECISIONS, để tìm đúng phần của mình theo auditHash đã nhận. */
  record?: { auditHash: string };
}

export interface SealBatchResponse {
  batchId: string;
  merkleRoot: string;
  treeSize: number;
  sealedAt: string;
  /** Theo đúng thứ tự hồ sơ gửi lên. Chỉ giao cho mỗi người phần của họ. */
  proofs: InclusionProof[];
  auditHash: string;
}

export interface VerifyProofRequest extends Omit<InclusionProof, "record"> {
  record: unknown;
}

export interface VerifyProofResponse {
  /** Chỉ true khi đường dẫn Merkle đúng VÀ gốc cây do chính hub này niêm phong. */
  valid: boolean;
  inclusionValid: boolean;
  rootSealed: boolean;
  batchId: string | null;
  sealedAt: string | null;
}

const log = new SealedLog("MERKLE_NOTARY", "notary");

const leafData = (record: unknown, salt: string) => Buffer.from(canonicalJson({ record, salt }), "utf8");

export function sealBatch(req: SealBatchRequest, now: Date = new Date()): SealBatchResponse {
  if (req.source !== undefined && req.source !== "RECORDS" && req.source !== "GUARDIAN_DECISIONS") {
    throw new IntelInputError("INVALID_SOURCE", "Trường 'source' phải là RECORDS hoặc GUARDIAN_DECISIONS.");
  }
  // Chỉ niêm phong mã băm: người gọi API không được đọc nội dung quyết định của người khác.
  const records =
    req.source === "GUARDIAN_DECISIONS"
      ? getGuardianAuditChain().slice(-MAX_RECORDS).map((entry) => ({ auditHash: entry.hash }))
      : req.records;
  if (!Array.isArray(records) || records.length === 0 || records.length > MAX_RECORDS) {
    throw new IntelInputError("INVALID_BATCH", `Lô bằng chứng phải có từ 1 đến ${MAX_RECORDS} hồ sơ.`);
  }

  const salts = records.map(() => randomBytes(32).toString("hex"));
  const leaves = records.map((record, i) => merkleLeafHash(leafData(record, salts[i])));
  const tree = buildMerkleTree(leaves);
  const root = tree.root.toString("hex");
  const batchId = `LO-${crypto.randomUUID()}`;
  const entry = log.append("BATCH_SEALED", { batchId, merkleRoot: root, treeSize: records.length }, now);
  return {
    batchId,
    merkleRoot: root,
    treeSize: records.length,
    sealedAt: entry.timestamp,
    proofs: salts.map((salt, leafIndex) => ({
      leafIndex,
      treeSize: records.length,
      salt,
      auditPath: tree.auditPaths[leafIndex].map((hash) => hash.toString("hex")),
      merkleRoot: root,
      ...(req.source === "GUARDIAN_DECISIONS" ? { record: records[leafIndex] as { auditHash: string } } : {}),
    })),
    auditHash: entry.hash,
  };
}

export function verifyProof(req: VerifyProofRequest): VerifyProofResponse {
  const isHex = (value: unknown): value is string => typeof value === "string" && HEX64.test(value);
  if (
    req.record === undefined ||
    !isHex(req.salt) ||
    !isHex(req.merkleRoot) ||
    !Array.isArray(req.auditPath) ||
    req.auditPath.length > 64 ||
    !req.auditPath.every(isHex) ||
    !Number.isSafeInteger(req.leafIndex) ||
    !Number.isSafeInteger(req.treeSize)
  ) {
    throw new IntelInputError("INVALID_PROOF", "Cần record, salt, leafIndex, treeSize, auditPath và merkleRoot (hex 64 ký tự).");
  }
  const inclusionValid = verifyInclusion(
    leafData(req.record, req.salt),
    req.leafIndex,
    req.treeSize,
    req.auditPath.map((hash) => Buffer.from(hash, "hex")),
    Buffer.from(req.merkleRoot, "hex"),
  );
  const batch = log.entries.find(
    (e) => e.eventKind === "BATCH_SEALED" && e.summary.merkleRoot === req.merkleRoot && e.summary.treeSize === req.treeSize,
  );
  return {
    valid: inclusionValid && batch !== undefined,
    inclusionValid,
    rootSealed: batch !== undefined,
    batchId: batch ? String(batch.summary.batchId) : null,
    sealedAt: batch?.timestamp ?? null,
  };
}

export const getNotaryLog = () => log.entries;

const DEFAULT_FILE = fileURLToPath(new URL("../../.cache/merkle-notary.json", import.meta.url));

/** Giữ danh sách gốc cây qua restart. Chỉ server gọi; gọi lại là vô hại. */
export const enableNotaryPersistence = (file: string = DEFAULT_FILE) => log.enable(file, new Date());
