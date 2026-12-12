import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

/**
 * Trạng thái dùng chung giữa các máy chạy song song trên Vercel.
 *
 * Mỗi máy có bộ nhớ riêng, nên bước hai của một việc (nhập PIN duyệt lệnh, nhập mã ghép gia đình) có thể rơi vào máy
 * chưa từng thấy bước một. Cổng chung gọi syncSharedState trước và sau mỗi yêu cầu để chép trạng thái qua Runtime Cache
 * của Vercel, vốn có sẵn và dùng chung trong một vùng. Dữ liệu luôn được mã hóa AES-256-GCM trước khi rời máy.
 *
 * Không chạy trên Vercel hoặc chưa đặt SCREEN_GUARDIAN_SECRET thì các hàm này không làm gì, mọi thứ ở trong RAM như cũ.
 *
 * shortcut: hai máy cùng ghi một nhóm trong vài chục mili giây thì lần ghi sau thắng; dữ liệu mất sau 24 giờ.
 * Cần chắc chắn hơn thì chuyển sang cơ sở dữ liệu.
 */
export interface SharedCache {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown, options?: { ttl?: number }): Promise<void>;
}

type State = Map<string, string>;
interface Slot {
  dump(): State;
  load(state: State): void;
}

const TTL_SEC = 24 * 3600;
const MAX_BLOB_CHARS = 1_800_000;
const SYNC_TIMEOUT_MS = 1_500;
const slots = new Map<string, Slot>();

const secret = () => process.env.SCREEN_GUARDIAN_SECRET?.trim() ?? "";

/** Khóa giống nhau trên mọi máy khi có bí mật máy chủ; chưa có thì ngẫu nhiên cho riêng tiến trình này. */
export function serverKey(purpose: string): Buffer {
  return secret() ? Buffer.from(hkdfSync("sha256", secret(), "trustshield-shared-state", purpose, 32)) : randomBytes(32);
}

/** Phân hệ nạp muộn phải nhận ngay trạng thái đã chép về, nếu không lần ghi kế tiếp sẽ hiểu nhầm là các mục đó đã bị xóa. */
function register(name: string, slot: Slot): void {
  slots.set(name, slot);
  const base = groups.get(name.split(".")[0]!)?.base;
  if (base) loadSlot(name, slot, base);
}

/** Dùng thay cho new Map(). Tên dạng "nhóm.kho"; giá trị phải chép được qua JSON. */
export function sharedMap<V>(name: string): Map<string, V> {
  const map = new Map<string, V>();
  register(name, {
    dump: () => new Map([...map].map(([key, value]) => [key, JSON.stringify(value)])),
    load(state) {
      for (const key of [...map.keys()]) if (!state.has(key)) map.delete(key);
      for (const [key, json] of state) if (!map.has(key) || JSON.stringify(map.get(key)) !== json) map.set(key, JSON.parse(json) as V);
    },
  });
  return map;
}

/** Cho mảng, tập hợp hay cặp khóa: cả giá trị là một khối. */
export function sharedValue<T>(name: string, get: () => T, set: (value: T) => void): void {
  register(name, {
    dump: () => new Map([["", JSON.stringify(get())]]),
    load(state) {
      const json = state.get("");
      if (json !== undefined && JSON.stringify(get()) !== json) set(JSON.parse(json) as T);
    },
  });
}

// ------------------------------------------------------------------ Mã hóa
function seal(state: State): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", serverKey("blob"), iv);
  const body = Buffer.concat([cipher.update(gzipSync(JSON.stringify([...state]))), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
}
function open(blob: string): State | null {
  try {
    const raw = Buffer.from(blob, "base64");
    const decipher = createDecipheriv("aes-256-gcm", serverKey("blob"), raw.subarray(0, 12));
    decipher.setAuthTag(raw.subarray(12, 28));
    return new Map(JSON.parse(gunzipSync(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()])).toString("utf8")) as [string, string][]);
  } catch {
    return null; // Bí mật máy chủ đã đổi hoặc dữ liệu hỏng: coi như chưa có gì.
  }
}

// ------------------------------------------------------------------ Runtime Cache của Vercel
/** Cùng cách gọi với getCache() của @vercel/functions, viết gọn để khỏi thêm gói phụ thuộc. */
function runtimeCache(): SharedCache | null {
  const context = (globalThis as Record<symbol, { get?: () => { cache?: SharedCache } | undefined } | undefined>)[Symbol.for("@vercel/request-context")];
  const fromContext = context?.get?.()?.cache;
  if (fromContext) return fromContext;
  const { RUNTIME_CACHE_ENDPOINT: endpoint, RUNTIME_CACHE_HEADERS: rawHeaders } = process.env;
  if (!endpoint || !rawHeaders) return null;
  let headers: Record<string, string>;
  try {
    headers = JSON.parse(rawHeaders) as Record<string, string>;
  } catch {
    return null;
  }
  const call = (key: string, init: RequestInit) => fetch(`${endpoint}${key}`, { ...init, signal: AbortSignal.timeout(1_000) });
  return {
    async get(key) {
      const res = await call(key, { headers });
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`runtime cache GET ${res.status}`);
      return res.headers.get("x-vercel-cache-state") === "fresh" ? res.json() : null;
    },
    async set(key, value, options) {
      const res = await call(key, { method: "POST", headers: { ...headers, "x-vercel-revalidate": String(options?.ttl ?? TTL_SEC) }, body: JSON.stringify(value) });
      if (!res.ok) throw new Error(`runtime cache SET ${res.status}`);
    },
  };
}

export function sharedStateMode(): "shared" | "no-secret" | "no-cache" {
  return !secret() ? "no-secret" : runtimeCache() ? "shared" : "no-cache";
}

// ------------------------------------------------------------------ Đồng bộ
interface Blob {
  rev: string;
  data: string;
}
interface GroupState {
  /** Trạng thái chung ở lần đồng bộ gần nhất. null: chưa đồng bộ lần nào. */
  base: State | null;
  /** Để nhận ra lần ghi trước chưa tới nơi: khi đó bản đọc lại vẫn mang số cũ. */
  unconfirmed: { rev: string | null; base: State | null } | null;
  queue: Promise<void>;
}
const groups = new Map<string, GroupState>();

const slotsOf = (group: string) => [...slots].filter(([name]) => name.startsWith(`${group}.`));
function dump(group: string): State {
  return new Map(slotsOf(group).flatMap(([name, slot]) => [...slot.dump()].map(([key, json]): [string, string] => [`${name}\n${key}`, json])));
}
function loadSlot(name: string, slot: Slot, state: State): void {
  const prefix = `${name}\n`;
  slot.load(new Map([...state].filter(([key]) => key.startsWith(prefix)).map(([key, json]): [string, string] => [key.slice(prefix.length), json])));
}
const same = (a: State, b: State) => a.size === b.size && [...a].every(([key, json]) => b.get(key) === json);

async function syncGroup(group: string, cache: SharedCache, write: boolean): Promise<void> {
  const state = groups.get(group)!;
  const key = `trustshield-state-v1-${group}`;
  const blob = (await cache.get(key)) as Blob | null | undefined;
  const remote = blob?.data ? open(blob.data) : null;
  const remoteRev = remote ? blob!.rev : null;
  if (state.unconfirmed && remoteRev === state.unconfirmed.rev) ({ base: state.base } = state.unconfirmed);
  state.unconfirmed = null;

  // Từ đây tới load() không có await, nên yêu cầu khác trên cùng máy không chen vào được.
  const local = dump(group);
  const merged: State = new Map(remote ?? local);
  if (remote) {
    for (const entry of new Set([...local.keys(), ...(state.base?.keys() ?? [])])) {
      const mine = local.get(entry);
      if (mine === state.base?.get(entry)) continue;
      // Máy mới khởi động: dữ liệu mẫu vừa sinh không được đè lên trạng thái chung.
      if (!state.base && merged.has(entry)) continue;
      if (mine === undefined) merged.delete(entry);
      else merged.set(entry, mine);
    }
    for (const [name, slot] of slotsOf(group)) loadSlot(name, slot, merged);
  }
  if (!write) {
    state.base = remote ? new Map(remote) : null;
    return;
  }
  if (remote && same(merged, remote)) {
    state.base = merged;
    return;
  }
  const data = seal(merged);
  if (data.length > MAX_BLOB_CHARS) {
    console.warn(`[shared-state] nhóm ${group} quá lớn (${data.length} ký tự), tạm ngừng chia sẻ.`);
    return;
  }
  state.unconfirmed = { rev: remoteRev, base: remote };
  state.base = merged;
  await cache.set(key, { rev: randomUUID(), data } satisfies Blob, { ttl: TTL_SEC });
}

/** write = false trước khi xử lý yêu cầu, true sau khi xử lý và trước khi trả lời. Không bao giờ ném lỗi. */
export async function syncSharedState(names: readonly string[], write: boolean): Promise<void> {
  const cache = names.length && secret() ? runtimeCache() : null;
  if (!cache) return;
  const work = names.map((group) => {
    const state = groups.get(group) ?? { base: null, unconfirmed: null, queue: Promise.resolve() };
    groups.set(group, state);
    state.queue = state.queue.then(() => syncGroup(group, cache, write)).catch((err: unknown) => {
      console.warn(`[shared-state] chưa đồng bộ được nhóm ${group}: ${err instanceof Error ? err.message : "lỗi lạ"}`);
    });
    return state.queue;
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([Promise.all(work), new Promise((done) => (timer = setTimeout(done, SYNC_TIMEOUT_MS)))]);
  clearTimeout(timer);
}
