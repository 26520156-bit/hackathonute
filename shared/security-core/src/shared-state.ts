import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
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
 * Runtime Cache có lúc trả bản cũ trong chốc lát. Mỗi bản ghi vì vậy mang số phiên bản: máy không bao giờ lùi về bản cũ hơn
 * bản mình đã thấy, và trình duyệt mang theo cookie ghi phiên bản tối thiểu cần thấy (xem sharedStateCookie).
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
const SYNC_TIMEOUT_MS = 2_500;
/** Chờ bản mới hiện ra trong bộ nhớ chung. */
const STALE_WAIT_MS = 1_200;
const STALE_STEP_MS = 100;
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
  /** Giờ ghi, tính bằng mili giây và luôn tăng. */
  v: number;
  data: string;
}
interface GroupState {
  /** Trạng thái chung ở lần đồng bộ gần nhất và phiên bản của nó. null: chưa đồng bộ lần nào. */
  base: State | null;
  version: number;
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

/** Đọc lại cho tới khi thấy ít nhất phiên bản cần có, hoặc hết giờ chờ. */
async function readBlob(cache: SharedCache, key: string, atLeast: number): Promise<{ version: number; state: State } | null> {
  const deadline = Date.now() + STALE_WAIT_MS;
  for (let attempt = 0; ; attempt += 1) {
    const blob = (await cache.get(key)) as Blob | null | undefined;
    const state = blob?.data ? open(blob.data) : null;
    const found = state ? { version: Number(blob!.v) || 0, state } : null;
    if (found && found.version >= atLeast) return found;
    // Không có gì và cũng không ai hứa là có: đọc thêm một lần cho chắc rồi coi là trống.
    if ((!atLeast && attempt >= 1) || Date.now() >= deadline) return found;
    await new Promise((done) => setTimeout(done, STALE_STEP_MS));
  }
}

async function syncGroup(group: string, cache: SharedCache, write: boolean, atLeast: number): Promise<void> {
  const state = groups.get(group)!;
  const key = `trustshield-state-v2-${group}`;
  const found = await readBlob(cache, key, Math.max(state.version, atLeast));
  // Bộ nhớ chung cũ hơn bản máy này đã thấy: dùng bản đã thấy, và ghi lại ở lượt ghi.
  const behind = state.base !== null && (found?.version ?? 0) < state.version;
  const remote = behind ? state.base : (found?.state ?? null);
  const version = behind ? state.version : (found?.version ?? 0);

  // Từ đây tới loadSlot không có await, nên yêu cầu khác trên cùng máy không chen vào được.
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
  if (!write || (remote && !behind && same(merged, remote))) {
    state.base = remote ? new Map(remote) : null;
    state.version = version;
    return;
  }
  const data = seal(merged);
  if (data.length > MAX_BLOB_CHARS) {
    console.warn(`[shared-state] nhóm ${group} quá lớn (${data.length} ký tự), tạm ngừng chia sẻ.`);
    return;
  }
  state.base = merged;
  state.version = Math.max(Date.now(), version + 1);
  await cache.set(key, { v: state.version, data } satisfies Blob, { ttl: TTL_SEC });
}

// ------------------------------------------------------------------ Phiên bản đi theo trình duyệt
const COOKIE = "ts_state";
/** Chỉ làm chậm chính người gửi nếu bị sửa, nên không cần ký. Số ở tương lai bị bỏ qua. */
function versionsFromCookie(header: string | undefined): Map<string, number> {
  const raw = new RegExp(`(?:^|;\\s*)${COOKIE}=([a-z0-9.:-]{1,400})`).exec(header ?? "")?.[1] ?? "";
  return new Map(raw.split(".").map((part): [string, number] => [part.split(":")[0]!, Number(part.split(":")[1])]).filter(([, v]) => v > 0 && v <= Date.now() + 5_000));
}

/** Set-Cookie để yêu cầu kế tiếp của trình duyệt này chờ đúng bản vừa ghi. null khi không có gì cần nhớ. */
export function sharedStateCookie(names: readonly string[], cookieHeader: string | undefined): string | null {
  const before = versionsFromCookie(cookieHeader);
  const after = new Map(before);
  for (const group of names) if (groups.get(group)?.version) after.set(group, groups.get(group)!.version);
  if ([...after].every(([group, v]) => before.get(group) === v)) return null;
  return `${COOKIE}=${[...after].map(([group, v]) => `${group}:${v}`).join(".")}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax`;
}

/** write = false trước khi xử lý yêu cầu, true sau khi xử lý và trước khi trả lời. Không bao giờ ném lỗi. */
export async function syncSharedState(names: readonly string[], write: boolean, cookieHeader?: string): Promise<void> {
  const cache = names.length && secret() ? runtimeCache() : null;
  if (!cache) return;
  const wanted = versionsFromCookie(cookieHeader);
  const work = names.map((group) => {
    const state = groups.get(group) ?? { base: null, version: 0, queue: Promise.resolve() };
    groups.set(group, state);
    state.queue = state.queue.then(() => syncGroup(group, cache, write, wanted.get(group) ?? 0)).catch((err: unknown) => {
      console.warn(`[shared-state] chưa đồng bộ được nhóm ${group}: ${err instanceof Error ? err.message : "lỗi lạ"}`);
    });
    return state.queue;
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([Promise.all(work), new Promise((done) => (timer = setTimeout(done, SYNC_TIMEOUT_MS)))]);
  clearTimeout(timer);
}
