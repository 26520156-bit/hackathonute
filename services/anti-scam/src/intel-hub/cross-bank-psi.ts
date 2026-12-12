import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { ActionVerdict } from "@hackathon/contracts";
import { canonicalJson } from "@hackathon/security-core";
import { IntelInputError, SEED_INDICATORS, canonicalIndicator } from "./community-threat-registry";

/**
 * Chia sẻ blacklist liên ngân hàng bằng Bloom filter có khóa (keyed Bloom filter).
 *
 * Ngân hàng tự dựng bộ lọc tại chỗ và chỉ gửi mảng bit đã ký; hub không nhận danh sách thô.
 * Phép thử là giao tập xấp xỉ: không bỏ sót phần tử đã nạp, có tỉ lệ báo nhầm nhỏ.
 *
 * GIỚI HẠN: đây không phải PSI mật mã đầy đủ (kiểu ECDH/OPRF). Bên giữ epochKey, gồm hub và mọi thành viên,
 * có thể dò từng số tài khoản để xem có trong bộ lọc không. Mô hình này chỉ bảo vệ trước bên ngoài liên minh
 * và trước thành viên trung thực; muốn chống thành viên dò quét phải thay bằng OPRF.
 */

const DEFAULT_TARGET_FPR = 0.001;
// Cao hơn mục tiêu vì tỉ lệ bit bật thực tế dao động ngẫu nhiên quanh kỳ vọng.
const MAX_ACCEPTED_FPR = 0.005;
const EPOCH_MS = 7 * 86_400_000;
const CLOCK_SKEW_MS = 5 * 60_000;
// Gói lớn nhất lọt qua giới hạn body 256KB của router.
const MAX_BIT_SIZE = 1_500_000;
// Kirsch–Mitzenmacher chỉ đạt FPR lý thuyết khi m đủ lớn: đo thực nghiệm với m = 152 cho 0,0061 thay vì 0,001,
// từ 8192 bit trở lên thì khớp. Sàn 1 KB cũng làm các danh sách ngắn có cùng kích thước gói.
const MIN_BIT_SIZE = 8_192;
// Với bộ lọc thưa, hai phần tử vẫn có thể trùng cả dãy vị trí; công thức không tính phần này (đo được khoảng 3e-6).
const FPR_FLOOR = 1e-5;
const MAX_HASH_COUNT = 32;
const MAX_BANKS = 200;
const BANK_ID_RE = /^[A-Z0-9_]{2,32}$/;

// Thiếu FEDERATION_MASTER_KEY thì khóa đổi mỗi lần chạy: chỉ ngân hàng mô phỏng trong tiến trình này dùng được.
const MASTER_KEY = process.env.FEDERATION_MASTER_KEY || randomBytes(32).toString("hex");
const deriveKey = (label: string) => createHmac("sha256", MASTER_KEY).update(label).digest();
const epochKey = (epoch: number) => deriveKey(`EPOCH|${epoch}`);
/** Mỗi ngân hàng một khóa ký riêng, nên thành viên này không giả được bộ lọc của thành viên khác. */
const bankSigningKey = (bankId: string) => deriveKey(`BANK|${bankId}`);

export type FederatedKind = "BANK_ACCOUNT" | "PHONE";

export interface BloomParameters {
  bitSize: number;
  hashCount: number;
  theoreticalFpr: number;
}

export interface FederationPackage {
  bankId: string;
  epoch: number;
  /** Tăng dần trong một epoch, chống gửi lại gói cũ để xóa các mục mới. */
  issuedAtMs: number;
  itemCount: number;
  bitSize: number;
  hashCount: number;
  bloomBase64: string;
  hmacSignature: string;
}

export interface FederationQueryRequest {
  value?: string;
  kind?: FederatedKind;
  /** Thay cho value: HMAC tính sẵn tại ngân hàng (computeItemToken), để số thô không rời ngân hàng. */
  itemToken?: string;
  epoch?: number;
}

export interface FederationQueryResponse {
  verdict: ActionVerdict;
  /** Chỉ trả số lượng, không nêu tên ngân hàng: tên là thông tin nghiệp vụ của thành viên đó. */
  matchedBankCount: number;
  checkedBankCount: number;
  /** Xác suất có ít nhất chừng này kết quả trùng khi số này không nằm trong blacklist nào. */
  falsePositiveProbability: number;
  epoch: number;
  lookupMicros: number;
  advice: string;
}

interface StoredFilter {
  bankId: string;
  epoch: number;
  issuedAtMs: number;
  itemCount: number;
  bitSize: number;
  hashCount: number;
  bits: Buffer;
  fillRatio: number;
  estimatedFpr: number;
  simulated: boolean;
}

export const currentEpoch = (now: Date) => Math.floor(now.getTime() / EPOCH_MS);

/** p ≈ (1 - e^(-kn/m))^k */
export const bloomFpr = (itemCount: number, bitSize: number, hashCount: number) =>
  (1 - Math.exp((-hashCount * itemCount) / bitSize)) ** hashCount;

/** m = -n·ln(p) / (ln 2)², k = (m/n)·ln 2, làm tròn m lên bội số 8 cho tới khi FPR lý thuyết đạt mục tiêu. */
export function optimalBloomParameters(itemCount: number, targetFpr: number = DEFAULT_TARGET_FPR): BloomParameters {
  if (!Number.isSafeInteger(itemCount) || itemCount < 1) {
    throw new IntelInputError("INVALID_FILTER", "Số phần tử của bộ lọc phải là số nguyên dương.");
  }
  if (!(targetFpr > 0 && targetFpr <= DEFAULT_TARGET_FPR)) {
    throw new IntelInputError("INVALID_FILTER", `Tỉ lệ báo nhầm mục tiêu phải trong khoảng (0, ${DEFAULT_TARGET_FPR}].`);
  }
  const idealBits = (-itemCount * Math.log(targetFpr)) / Math.LN2 ** 2;
  const hashCount = Math.max(1, Math.round((idealBits / itemCount) * Math.LN2));
  let bitSize = Math.ceil(idealBits / 8) * 8;
  while (bloomFpr(itemCount, bitSize, hashCount) > targetFpr) bitSize += 8;
  if (bitSize > MAX_BIT_SIZE || hashCount > MAX_HASH_COUNT) {
    throw new IntelInputError("INVALID_FILTER", "Bộ lọc vượt quá kích thước cho phép, hãy chia nhỏ danh sách.");
  }
  return { bitSize, hashCount, theoreticalFpr: bloomFpr(itemCount, bitSize, hashCount) };
}

/** HMAC-SHA256 của định danh đã chuẩn hóa dưới khóa của epoch. Chạy phía ngân hàng. */
export function computeItemToken(value: string, kind: FederatedKind, epoch: number): string {
  return createHmac("sha256", epochKey(epoch)).update(`${kind}|${canonicalIndicator(value, kind)}`).digest("hex");
}

/** Kirsch–Mitzenmacher: g_i = h1 + i·h2 (mod m). h2 lẻ để không chung ước 2 với m (bội số của 8). */
function* bloomPositions(token: Buffer, bitSize: number, hashCount: number): Generator<number> {
  const m = BigInt(bitSize);
  let position = Number(token.readBigUInt64BE(0) % m);
  const step = Number((token.readBigUInt64BE(8) | 1n) % m);
  for (let i = 0; i < hashCount; i++) {
    yield position;
    position = (position + step) % bitSize;
  }
}

function mightContain(filter: Pick<StoredFilter, "bits" | "bitSize" | "hashCount">, token: Buffer): boolean {
  for (const p of bloomPositions(token, filter.bitSize, filter.hashCount)) {
    if ((filter.bits[p >> 3] & (1 << (p & 7))) === 0) return false;
  }
  return true;
}

function countBits(bits: Buffer): number {
  let total = 0;
  for (let byte of bits) for (; byte; byte &= byte - 1) total += 1;
  return total;
}

function fillBits(tokens: Iterable<string>, bitSize: number, hashCount: number): Buffer {
  const bits = Buffer.alloc(bitSize / 8);
  for (const token of tokens) {
    for (const p of bloomPositions(Buffer.from(token, "hex"), bitSize, hashCount)) bits[p >> 3] |= 1 << (p & 7);
  }
  return bits;
}

const signPackage = (pkg: Omit<FederationPackage, "hmacSignature">) =>
  createHmac("sha256", bankSigningKey(pkg.bankId)).update(`FEDERATION_FILTER|${canonicalJson(pkg)}`).digest();

/** Chạy phía ngân hàng: danh sách thô chỉ tồn tại ở đây, kết quả trả về chỉ có mảng bit và chữ ký. */
export function buildFederationPackage(
  bankId: string,
  items: readonly { value: string; kind: FederatedKind }[],
  now: Date = new Date(),
  targetFpr: number = DEFAULT_TARGET_FPR,
): FederationPackage {
  if (!BANK_ID_RE.test(bankId)) throw new IntelInputError("INVALID_BANK", "bankId chỉ gồm A-Z, 0-9, _ (2-32 ký tự).");
  const epoch = currentEpoch(now);
  const tokens = new Set(items.map((item) => computeItemToken(item.value, item.kind, epoch)));
  const { hashCount, ...optimal } = optimalBloomParameters(tokens.size, targetFpr);
  let bitSize = Math.max(optimal.bitSize, MIN_BIT_SIZE);
  let bits = fillBits(tokens, bitSize, hashCount);
  // Công thức chỉ đúng theo kỳ vọng; danh sách ngắn dao động mạnh nên nới m theo mật độ bit đo được.
  while ((countBits(bits) / bitSize) ** hashCount > targetFpr) {
    bitSize += Math.max(8, Math.ceil(bitSize / 400) * 8);
    bits = fillBits(tokens, bitSize, hashCount);
  }
  if (bitSize > MAX_BIT_SIZE) throw new IntelInputError("INVALID_FILTER", "Bộ lọc vượt quá kích thước cho phép, hãy chia nhỏ danh sách.");
  const unsigned = {
    bankId,
    epoch,
    issuedAtMs: now.getTime(),
    itemCount: tokens.size,
    bitSize,
    hashCount,
    bloomBase64: bits.toString("base64"),
  };
  return { ...unsigned, hmacSignature: signPackage(unsigned).toString("hex") };
}

// shortcut: bộ lọc nằm trong RAM của một tiến trình, ngân hàng gửi lại sau restart; chuyển sang DB khi có liên minh thật.
const filters = new Map<string, StoredFilter>();
let queryCount = 0;

const inRange = (value: unknown, min: number, max: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max;

export interface PublishFilterResponse {
  accepted: true;
  bankId: string;
  epoch: number;
  itemCount: number;
  estimatedFpr: number;
}

export function publishFilter(pkg: FederationPackage, now: Date = new Date(), simulated = false): PublishFilterResponse {
  const { hmacSignature, ...unsigned } = pkg;
  if (typeof pkg.bankId !== "string" || !BANK_ID_RE.test(pkg.bankId)) {
    throw new IntelInputError("INVALID_BANK", "bankId chỉ gồm A-Z, 0-9, _ (2-32 ký tự).");
  }
  // Xác thực trước khi tin bất kỳ trường nào khác.
  const provided = Buffer.from(typeof hmacSignature === "string" ? hmacSignature : "", "hex");
  const expected = signPackage(unsigned);
  if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
    throw new IntelInputError("INVALID_SIGNATURE", "Chữ ký gói liên bang không hợp lệ.");
  }

  const epoch = currentEpoch(now);
  if (pkg.epoch !== epoch) {
    throw new IntelInputError("STALE_EPOCH", `Gói thuộc epoch ${pkg.epoch}, hub chỉ nhận epoch hiện tại ${epoch}.`);
  }
  if (!inRange(pkg.issuedAtMs, epoch * EPOCH_MS, now.getTime() + CLOCK_SKEW_MS)) {
    throw new IntelInputError("INVALID_FILTER", "Thời điểm phát hành gói không hợp lệ.");
  }
  if (
    !inRange(pkg.itemCount, 1, MAX_BIT_SIZE) ||
    !inRange(pkg.bitSize, MIN_BIT_SIZE, MAX_BIT_SIZE) ||
    pkg.bitSize % 8 !== 0 ||
    !inRange(pkg.hashCount, 1, MAX_HASH_COUNT) ||
    typeof pkg.bloomBase64 !== "string"
  ) {
    throw new IntelInputError("INVALID_FILTER", "Tham số bộ lọc không hợp lệ.");
  }
  const bits = Buffer.from(pkg.bloomBase64, "base64");
  if (bits.length !== pkg.bitSize / 8) throw new IntelInputError("INVALID_FILTER", "Độ dài mảng bit không khớp bitSize.");

  // Ngân hàng hợp lệ bị chiếm quyền có thể gửi bộ lọc bật gần hết bit, khiến mọi khách hàng bị báo trùng.
  const setBits = countBits(bits);
  const fillRatio = setBits / pkg.bitSize;
  const estimatedFpr = Math.max(FPR_FLOOR, fillRatio ** pkg.hashCount);
  if (setBits === 0 || setBits > pkg.itemCount * pkg.hashCount || estimatedFpr > MAX_ACCEPTED_FPR) {
    throw new IntelInputError("POISONED_FILTER", "Mật độ bit không khớp số phần tử khai báo, từ chối để tránh báo nhầm hàng loạt.");
  }

  const previous = filters.get(pkg.bankId);
  if (previous && !previous.simulated && previous.epoch === epoch && pkg.issuedAtMs <= previous.issuedAtMs) {
    throw new IntelInputError("FILTER_REPLAYED", "Đã có bộ lọc mới hơn hoặc trùng thời điểm từ ngân hàng này.");
  }
  if (!previous && filters.size >= MAX_BANKS) throw new IntelInputError("REGISTRY_FULL", "Liên minh đã đủ số ngân hàng tối đa.");
  filters.set(pkg.bankId, {
    bankId: pkg.bankId,
    epoch,
    issuedAtMs: pkg.issuedAtMs,
    itemCount: pkg.itemCount,
    bitSize: pkg.bitSize,
    hashCount: pkg.hashCount,
    bits,
    fillRatio,
    estimatedFpr,
    simulated,
  });
  return { accepted: true, bankId: pkg.bankId, epoch, itemCount: pkg.itemCount, estimatedFpr };
}

/** Ba ngân hàng mô phỏng, dùng dữ liệu mẫu tự đặt; không phải dữ liệu của ngân hàng nào. */
const SIMULATED_BANKS = ["SIM_VCB", "SIM_MBB", "SIM_TCB"] as const;

function simulatedItems(bankIndex: number) {
  return SEED_INDICATORS.flatMap(([kind, value], i) =>
    kind !== "URL" && /^(?:9900|0600)/.test(value) && (i % 3 === bankIndex || (i % 5 === 0 && i % 3 === (bankIndex + 1) % 3))
      ? [{ value, kind }]
      : [],
  );
}

function refreshFilters(now: Date): void {
  const epoch = currentEpoch(now);
  for (const [bankId, filter] of filters) if (filter.epoch !== epoch) filters.delete(bankId);
  SIMULATED_BANKS.forEach((bankId, i) => {
    if (!filters.has(bankId)) publishFilter(buildFederationPackage(bankId, simulatedItems(i), now), now, true);
  });
}

/** P(X >= k) với mỗi bộ lọc báo nhầm độc lập theo xác suất riêng. */
function probabilityAtLeast(rates: readonly number[], k: number): number {
  let distribution = [1];
  for (const p of rates) {
    const next = Array<number>(distribution.length + 1).fill(0);
    distribution.forEach((q, i) => {
      next[i] += q * (1 - p);
      next[i + 1] += q * p;
    });
    distribution = next;
  }
  return Math.min(1, distribution.slice(k).reduce((sum, q) => sum + q, 0));
}

function resolveToken(req: FederationQueryRequest, epoch: number): Buffer {
  if (req.itemToken !== undefined) {
    if (typeof req.itemToken !== "string" || !/^[0-9a-f]{64}$/.test(req.itemToken)) {
      throw new IntelInputError("INVALID_VALUE", "Trường 'itemToken' phải là 64 ký tự hex.");
    }
    if (req.epoch !== epoch) throw new IntelInputError("STALE_EPOCH", `itemToken phải đi kèm epoch hiện tại ${epoch}.`);
    return Buffer.from(req.itemToken, "hex");
  }
  if (req.kind !== "BANK_ACCOUNT" && req.kind !== "PHONE") {
    throw new IntelInputError("INVALID_KIND", "Trường 'kind' phải là BANK_ACCOUNT hoặc PHONE.");
  }
  return Buffer.from(computeItemToken(req.value as string, req.kind, epoch), "hex");
}

export function queryFederation(req: FederationQueryRequest, now: Date = new Date()): FederationQueryResponse {
  refreshFilters(now);
  const epoch = currentEpoch(now);
  const token = resolveToken(req, epoch);
  const active = [...filters.values()];

  const started = performance.now();
  const matched = active.filter((filter) => mightContain(filter, token)).length;
  const lookupMicros = Number(((performance.now() - started) * 1000).toFixed(1));
  queryCount += 1;

  const falsePositiveProbability = matched === 0 ? 0 : probabilityAtLeast(active.map((f) => f.estimatedFpr), matched);
  return {
    // Kết quả xác suất không đủ để tự chặn giao dịch của khách hàng.
    verdict: matched >= 2 ? "HOLD_GUARDIAN" : matched === 1 ? "WARN" : "ALLOW",
    matchedBankCount: matched,
    checkedBankCount: active.length,
    falsePositiveProbability,
    epoch,
    lookupMicros,
    advice:
      matched === 0
        ? "Không ngân hàng nào trong liên minh cảnh báo số này. Điều này KHÔNG có nghĩa là an toàn."
        : `${matched}/${active.length} ngân hàng cảnh báo số này. Đây là kết quả xác suất, cần xác minh thủ công trước khi phong tỏa.`,
  };
}

export function federationStats(now: Date = new Date()) {
  refreshFilters(now);
  return {
    epoch: currentEpoch(now),
    epochEndsAt: new Date((currentEpoch(now) + 1) * EPOCH_MS).toISOString(),
    queryCount,
    banks: [...filters.values()].map((f) => ({
      bankId: f.bankId,
      simulated: f.simulated,
      itemCount: f.itemCount,
      bitSize: f.bitSize,
      hashCount: f.hashCount,
      fillRatio: Number(f.fillRatio.toFixed(4)),
      estimatedFpr: f.estimatedFpr,
      issuedAt: new Date(f.issuedAtMs).toISOString(),
    })),
    privacyModel: "KEYED_BLOOM_SEMI_HONEST",
    limitation: "Bên giữ khóa epoch có thể dò từng số; không thay thế được PSI dựa trên ECDH/OPRF.",
  };
}
