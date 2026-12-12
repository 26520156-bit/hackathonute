import { resolve4, resolveMx, resolveTxt } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import { connect as tlsConnect } from "node:tls";
import type { RiskLevel } from "@hackathon/contracts";
import { CircuitBreaker, clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { analyzePhishingUrl } from "../src/engines/phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — PRODUCTION LAB #2: LIVE DNS / TLS X.509 DOMAIN REPUTATION & SSRF HARD-LOCK GUARD
 * Route: POST /api/v1/scam/prod/inspect-domain-live
 * - Khóa cứng SSRF trước khi mở socket: chặn localhost, 127.0.0.0/8, 10/8, 172.16/12, 192.168/16,
 *   169.254/16, 0.0.0.0, [::1], fc00::/7, fe80::/10, IP thập phân/hex/bát phân (2130706433, 0x7f000001, 0177.0.0.1),
 *   file://, gopher://, javascript:, data:.
 * - Khi liveNetworkCheck=true & offlineMode!=true: tra cứu DNS (A, MX, SPF, _dmarc) + chứng chỉ TLS X.509 thật
 *   (timeout 2s, CircuitBreaker + LRU Cache 10 phút) phát hiện SSL mới cấp < 14 ngày.
 */

export interface SsrfCheckResult {
  blocked: boolean;
  reason: string | null;
  normalizedIp: string | null;
  dangerousScheme: string | null;
}

const DANGEROUS_SCHEMES_RE = /^\s*(file|gopher|javascript|data|ftp|dict|ldap|ldaps|smb|jar|vbscript):/i;
/** Danh sách cho phép: mọi giao thức dạng "xxx://" khác http và https đều bị chặn, kể cả loại chưa liệt kê ở trên. */
const OTHER_SCHEME_RE = /^\s*(?!https?:)([a-z][a-z0-9+.-]{0,30}):\/\//i;

const INTERNAL_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "host.docker.internal",
]);

function parseSingleIpv4Part(part: string): number | null {
  if (!part) return null;
  if (/^0x[0-9a-f]+$/i.test(part)) return Number.parseInt(part.slice(2), 16);
  if (/^0[0-7]+$/.test(part)) return Number.parseInt(part, 8);
  if (/^\d+$/.test(part)) return Number.parseInt(part, 10);
  return null;
}

/** Giải mã IPv4 ở mọi hình thức lách luật: dotted-decimal, decimal integer (2130706433), hex (0x7f000001), octal (0177.0.0.1), shorthand (127.1) */
export function parseObfuscatedIpv4(host: string): [number, number, number, number] | null {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return null;
  const parts = clean.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const p of parts) {
    const n = parseSingleIpv4Part(p);
    if (n === null || !Number.isFinite(n) || n < 0) return null;
    nums.push(n);
  }

  let val = 0;
  if (nums.length === 1) {
    if (nums[0] > 0xffffffff) return null;
    val = nums[0] >>> 0;
  } else if (nums.length === 2) {
    if (nums[0] > 255 || nums[1] > 0xffffff) return null;
    val = ((nums[0] << 24) | nums[1]) >>> 0;
  } else if (nums.length === 3) {
    if (nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff) return null;
    val = ((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0;
  } else {
    if (nums.some((n) => n > 255)) return null;
    val = ((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
  }

  return [(val >>> 24) & 255, (val >>> 16) & 255, (val >>> 8) & 255, val & 255];
}

export function isPrivateOrReservedIpv4(octets: [number, number, number, number]): { private: boolean; cidr: string | null } {
  const [a, b] = octets;
  if (a === 0) return { private: true, cidr: "0.0.0.0/8 (Unspecified)" };
  if (a === 10) return { private: true, cidr: "10.0.0.0/8 (RFC1918 Private)" };
  if (a === 100 && b >= 64 && b <= 127) return { private: true, cidr: "100.64.0.0/10 (CGNAT)" };
  if (a === 127) return { private: true, cidr: "127.0.0.0/8 (Loopback)" };
  if (a === 169 && b === 254) return { private: true, cidr: "169.254.0.0/16 (Link-Local / Cloud Metadata)" };
  if (a === 172 && b >= 16 && b <= 31) return { private: true, cidr: "172.16.0.0/12 (RFC1918 Private)" };
  if (a === 192 && b === 168) return { private: true, cidr: "192.168.0.0/16 (RFC1918 Private)" };
  if (a === 192 && b === 0 && (octets[2] === 0 || octets[2] === 2)) return { private: true, cidr: "192.0.0.0/24, 192.0.2.0/24 (Reserved)" };
  if (a === 198 && (b === 18 || b === 19)) return { private: true, cidr: "198.18.0.0/15 (Benchmark)" };
  if ((a === 198 && b === 51 && octets[2] === 100) || (a === 203 && b === 0 && octets[2] === 113)) {
    return { private: true, cidr: "198.51.100.0/24, 203.0.113.0/24 (Documentation)" };
  }
  if (a >= 224) return { private: true, cidr: "224.0.0.0/4+ (Multicast/Reserved)" };
  return { private: false, cidr: null };
}

/**
 * BlockList so theo giá trị địa chỉ chứ không theo cách viết, nên mọi dạng rút gọn hay viết đủ đều như nhau.
 * Các dải mang địa chỉ IPv4 bên trong (::/96, NAT64, 6to4, Teredo) bị chặn cả dải: trang web công khai không dùng.
 */
const RESERVED_IPV6 = new BlockList();
for (const [prefix, bits] of [
  ["::", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16],
  ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) {
  RESERVED_IPV6.addSubnet(prefix, bits, "ipv6");
}

function isPrivateOrReservedIpv6(rawHost: string): { private: boolean; reason: string | null } {
  const h = rawHost.replace(/^\[|\]$/g, "").toLowerCase();
  if (!h.includes(":")) return { private: false, reason: null };
  const address = h.split("%")[0]; // bỏ tên card mạng: fe80::1%eth0
  if (isIP(address) === 6 && RESERVED_IPV6.check(address, "ipv6")) {
    return { private: true, reason: "IPv6 nội bộ hoặc dành riêng" };
  }

  if (h === "::1" || h === "::" || /^0+:0+:0+:0+:0+:0+:0+:[01]$/.test(h)) {
    return { private: true, reason: "IPv6 Loopback / Unspecified ([::1] / [::])" };
  }
  if (/^(?:fc|fd)[0-9a-f]{2}:/.test(h)) {
    return { private: true, reason: "IPv6 Unique Local Address (fc00::/7)" };
  }
  if (/^fe[89ab][0-9a-f]:/.test(h)) {
    return { private: true, reason: "IPv6 Link-Local Address (fe80::/10)" };
  }
  // IPv4-mapped IPv6: ::ffff:127.0.0.1 hoặc ::ffff:7f00:1
  const mappedDec = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedDec) {
    const octs = parseObfuscatedIpv4(mappedDec[1]);
    if (octs && isPrivateOrReservedIpv4(octs).private) {
      return { private: true, reason: `IPv4-mapped IPv6 nội bộ (${h})` };
    }
  }
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    const octs: [number, number, number, number] = [(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255];
    if (isPrivateOrReservedIpv4(octs).private) {
      return { private: true, reason: `IPv4-mapped IPv6 Hex nội bộ (${octs.join(".")})` };
    }
  }
  return { private: false, reason: null };
}

/** Trích raw host từ URL trước khi URL parser tự động chuẩn hóa để phát hiện mọi dạng né SSRF */
function extractRawHostCandidate(input: string): string | null {
  const trimmed = input.trim();
  const afterScheme = trimmed.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#\s]+)/i);
  let authority = afterScheme ? afterScheme[1] : trimmed.split(/[/?#\s]/)[0];
  if (!authority) return null;
  // Bóc userinfo nếu có (@)
  const atIdx = authority.lastIndexOf("@");
  if (atIdx >= 0) authority = authority.slice(atIdx + 1);
  // Bóc IPv6 trong dấu ngoặc vuông hoặc port :4001
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    return close > 0 ? authority.slice(0, close + 1) : authority;
  }
  return authority.replace(/:\d+$/, "");
}

export function checkSsrfViolation(rawInput: string): SsrfCheckResult {
  const trimmed = (rawInput ?? "").trim();
  if (!trimmed) {
    return { blocked: false, reason: null, normalizedIp: null, dangerousScheme: null };
  }

  // 1. Chặn giao thức nguy hiểm (file://, gopher://, javascript:, data:, ...)
  const schemeHit = trimmed.match(DANGEROUS_SCHEMES_RE);
  if (schemeHit) {
    const scheme = schemeHit[1].toLowerCase();
    return {
      blocked: true,
      reason: `SSRF / Dangerous URI Scheme bị khóa cứng: giao thức '${scheme}://' bị cấm tuyệt đối.`,
      normalizedIp: null,
      dangerousScheme: scheme,
    };
  }

  const otherScheme = trimmed.match(OTHER_SCHEME_RE);
  if (otherScheme) {
    const scheme = otherScheme[1].toLowerCase();
    return {
      blocked: true,
      reason: `SSRF Hard-Lock: chỉ chấp nhận http và https, giao thức '${scheme}://' bị chặn.`,
      normalizedIp: null,
      dangerousScheme: scheme,
    };
  }

  // 2. Lấy raw host & kiểm tra danh sách hostname nội bộ
  const rawHost = extractRawHostCandidate(trimmed);
  const candidates = new Set<string>();
  if (rawHost) candidates.add(rawHost.toLowerCase());
  try {
    const parsed = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    candidates.add(parsed.hostname.toLowerCase());
  } catch {
    // keep rawHost
  }

  for (const host of candidates) {
    const stripped = host.replace(/\.$/, "");
    if (
      INTERNAL_HOSTNAMES.has(stripped) ||
      stripped.endsWith(".localhost") ||
      stripped.endsWith(".local") ||
      stripped.endsWith(".internal")
    ) {
      return {
        blocked: true,
        reason: `SSRF Hard-Lock: Chặn tuyệt đối địa chỉ nội bộ '${host}'.`,
        normalizedIp: host === "localhost" ? "127.0.0.1" : null,
        dangerousScheme: null,
      };
    }

    const ipv6Check = isPrivateOrReservedIpv6(stripped);
    if (ipv6Check.private) {
      return {
        blocked: true,
        reason: `SSRF Hard-Lock: ${ipv6Check.reason} ('${host}').`,
        normalizedIp: stripped,
        dangerousScheme: null,
      };
    }

    const octets = parseObfuscatedIpv4(stripped);
    if (octets) {
      const priv = isPrivateOrReservedIpv4(octets);
      if (priv.private) {
        const ipStr = octets.join(".");
        return {
          blocked: true,
          reason: `SSRF Hard-Lock: Chặn địa chỉ IP nội bộ/dành riêng '${ipStr}' (${priv.cidr}) từ chuỗi '${host}'.`,
          normalizedIp: ipStr,
          dangerousScheme: null,
        };
      }
    }
  }

  return { blocked: false, reason: null, normalizedIp: null, dangerousScheme: null };
}

// ============================================================================
// LIVE DNS (A / MX / SPF / DMARC) & TLS X.509 CERTIFICATE INSPECTOR
// ============================================================================

export interface LiveDomainInspectRequest {
  urlOrDomain: string;
  liveNetworkCheck?: boolean;
  offlineMode?: boolean;
}

export interface LiveDomainReputationResponse {
  domain: string | null;
  verdict: "OFFICIAL_SAFE" | "LOW_RISK" | "SUSPICIOUS" | "DANGEROUS_PHISHING" | "SSRF_BLOCKED";
  riskScore: number;
  riskLevel: RiskLevel;
  ssrfBlocked: boolean;
  impersonatedBrand: string | null;
  networkMode: "LIVE_DNS_TLS" | "OFFLINE_FAST" | "CACHE_HIT" | "BLOCKED_BEFORE_SOCKET";
  dns: {
    aRecords: string[];
    mxRecords: string[];
    hasSpf: boolean | null;
    hasDmarc: boolean | null;
  } | null;
  tlsCertificate: {
    issuer: string | null;
    subjectCn: string | null;
    validFrom: string | null;
    validTo: string | null;
    certAgeDays: number | null;
    freshCertWarning: boolean;
    subjectAltNames: string[];
  } | null;
  flags: string[];
}

interface CacheEntry {
  expiresAt: number;
  dns: NonNullable<LiveDomainReputationResponse["dns"]>;
  tlsCertificate: LiveDomainReputationResponse["tlsCertificate"];
  networkFlags: string[];
  networkScoreBonus: number;
}

const LRU_MAX = 256;
const CACHE_TTL_MS = 10 * 60_000;
const domainCache = new Map<string, CacheEntry>();
const liveProbeBreaker = new CircuitBreaker("live-dns-tls-inspector", 4, 30_000);
const NETWORK_TIMEOUT_MS = 2_000;

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("NETWORK_TIMEOUT")), ms);
    promise.then(
      (v) => { clearTimeout(t); resolve(v); },
      (e) => { clearTimeout(t); reject(e); },
    );
  });
}

function inspectTlsSocket(safeIp: string, servername: string): Promise<LiveDomainReputationResponse["tlsCertificate"]> {
  return new Promise((resolve) => {
    const socket = tlsConnect({
      host: safeIp,
      port: 443,
      servername,
      rejectUnauthorized: false,
      timeout: NETWORK_TIMEOUT_MS,
    });

    let settled = false;
    const done = (val: LiveDomainReputationResponse["tlsCertificate"]) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(val);
    };

    const timer = setTimeout(() => done(null), NETWORK_TIMEOUT_MS);

    socket.once("secureConnect", () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate();
      if (!cert || Object.keys(cert).length === 0) {
        done(null);
        return;
      }
      const validFrom = typeof cert.valid_from === "string" ? cert.valid_from : null;
      const validTo = typeof cert.valid_to === "string" ? cert.valid_to : null;
      const fromMs = validFrom ? Date.parse(validFrom) : Number.NaN;
      const certAgeDays = Number.isFinite(fromMs)
        ? Math.max(0, Math.round((Date.now() - fromMs) / 86_400_000))
        : null;
      const issuer = cert.issuer?.O ?? cert.issuer?.CN ?? null;
      const subjectCn = cert.subject?.CN ?? null;
      const altNames = typeof cert.subjectaltname === "string"
        ? cert.subjectaltname.split(",").map((s) => s.trim().replace(/^DNS:/i, "")).slice(0, 12)
        : [];

      done({
        issuer: Array.isArray(issuer) ? issuer[0] : issuer,
        subjectCn: Array.isArray(subjectCn) ? subjectCn[0] : subjectCn,
        validFrom,
        validTo,
        certAgeDays,
        freshCertWarning: certAgeDays !== null && certAgeDays < 14,
        subjectAltNames: altNames,
      });
    });

    socket.once("error", () => {
      clearTimeout(timer);
      done(null);
    });
    socket.once("timeout", () => {
      clearTimeout(timer);
      done(null);
    });
  });
}

async function probeLiveDnsAndTls(domain: string, isOfficialSafe: boolean): Promise<CacheEntry> {
  const networkFlags: string[] = [];
  let networkScoreBonus = 0;

  const [aRes, mxRes, txtRes, dmarcRes] = await Promise.allSettled([
    withTimeout(resolve4(domain), NETWORK_TIMEOUT_MS),
    withTimeout(resolveMx(domain), NETWORK_TIMEOUT_MS),
    withTimeout(resolveTxt(domain), NETWORK_TIMEOUT_MS),
    withTimeout(resolveTxt(`_dmarc.${domain}`), NETWORK_TIMEOUT_MS),
  ]);

  const aRecords = aRes.status === "fulfilled" ? aRes.value.slice(0, 6) : [];
  const mxRecords = mxRes.status === "fulfilled" ? mxRes.value.map((m) => m.exchange).slice(0, 4) : [];
  const txtFlat = txtRes.status === "fulfilled" ? txtRes.value.map((chunks) => chunks.join("")) : [];
  const dmarcFlat = dmarcRes.status === "fulfilled" ? dmarcRes.value.map((chunks) => chunks.join("")) : [];

  const hasSpf = txtRes.status === "fulfilled" ? txtFlat.some((t) => /^v=spf1\b/i.test(t.trim())) : null;
  const hasDmarc = dmarcRes.status === "fulfilled" ? dmarcFlat.some((t) => /^v=DMARC1\b/i.test(t.trim())) : null;

  // Chống DNS Rebinding SSRF: kiểm tra mọi IP vừa phân giải trước khi kết nối TLS!
  let safeIpForTls: string | null = null;
  for (const ip of aRecords) {
    const octs = parseObfuscatedIpv4(ip);
    if (!octs || isPrivateOrReservedIpv4(octs).private) {
      networkScoreBonus += 95;
      // Không nêu địa chỉ: người lạ sẽ dùng API này để dò sơ đồ mạng nội bộ qua máy chủ DNS của ta.
      networkFlags.push(`DNS Rebinding SSRF bị chặn: '${domain}' phân giải về địa chỉ nội bộ.`);
      safeIpForTls = null;
      aRecords.length = 0;
      break;
    }
    if (!safeIpForTls) safeIpForTls = ip;
  }

  let tlsCertificate: LiveDomainReputationResponse["tlsCertificate"] = null;
  if (safeIpForTls) {
    tlsCertificate = await inspectTlsSocket(safeIpForTls, domain);
    if (tlsCertificate?.freshCertWarning && !isOfficialSafe) {
      networkScoreBonus += 32;
      networkFlags.push(
        `Chứng chỉ SSL/TLS mới cấp chỉ ${tlsCertificate.certAgeDays} ngày trước (< 14 ngày, Issuer: ${tlsCertificate.issuer ?? "Unknown"}) — dấu hiệu trang lừa đảo mới dựng!`,
      );
    }
  }

  if (!isOfficialSafe) {
    if (hasSpf === false && hasDmarc === false) {
      networkScoreBonus += 15;
      networkFlags.push("Tên miền thiếu cả bản ghi bảo mật email SPF lẫn DMARC.");
    }
  }

  const entry: CacheEntry = {
    expiresAt: Date.now() + CACHE_TTL_MS,
    dns: { aRecords, mxRecords, hasSpf, hasDmarc },
    tlsCertificate,
    networkFlags,
    networkScoreBonus,
  };

  if (domainCache.size >= LRU_MAX) {
    const oldest = domainCache.keys().next().value;
    if (oldest !== undefined) domainCache.delete(oldest);
  }
  domainCache.set(domain, entry);
  return entry;
}

const REBINDING_FLAG = "DNS Rebinding SSRF";

function ssrfBlockedResponse(domain: string | null, reason: string | null): LiveDomainReputationResponse {
  return {
    domain,
    verdict: "SSRF_BLOCKED",
    riskScore: 100,
    riskLevel: "CRITICAL",
    ssrfBlocked: true,
    impersonatedBrand: null,
    networkMode: "BLOCKED_BEFORE_SOCKET",
    dns: null,
    tlsCertificate: null,
    flags: [reason ?? "Chặn SSRF: địa chỉ nội bộ hoặc giao thức nguy hiểm."],
  };
}

export async function inspectDomainLiveReputation(
  req: LiveDomainInspectRequest,
): Promise<LiveDomainReputationResponse> {
  const raw = (req.urlOrDomain ?? "").trim();

  // 1. SSRF Hard-Lock Guard — chạy ĐẦU TIÊN trước khi chạm bất kỳ socket mạng nào!
  const ssrf = checkSsrfViolation(raw);
  if (ssrf.blocked) return ssrfBlockedResponse(extractRawHostCandidate(raw), ssrf.reason);

  // 2. Phân tích Phishing nền tảng (31 thương hiệu VN, Punycode, Subdomain, Redirect)
  const base = analyzePhishingUrl(raw);
  const domain = base.domain;
  const flags = [...base.flags];
  let score = base.riskScore;

  // Tên miền sắp tra cứu được bóc ra từ một đoạn chữ, nên có thể khác chuỗi vừa kiểm tra ở bước 1.
  const extracted = domain ? checkSsrfViolation(domain) : null;
  if (extracted?.blocked) return ssrfBlockedResponse(domain, extracted.reason);

  const shouldProbeLive = Boolean(req.liveNetworkCheck) && req.offlineMode !== true && Boolean(domain);
  if (!shouldProbeLive || !domain) {
    return {
      domain,
      verdict: base.verdict,
      riskScore: score,
      riskLevel: base.riskLevel,
      ssrfBlocked: false,
      impersonatedBrand: base.impersonatedBrand,
      networkMode: "OFFLINE_FAST",
      dns: null,
      tlsCertificate: null,
      flags,
    };
  }

  // 3. Kiểm tra LRU Cache 10 phút
  const cached = domainCache.get(domain);
  if (cached && cached.expiresAt > Date.now()) {
    const mergedScore = clampRiskScore(score + cached.networkScoreBonus);
    const mergedFlags = Array.from(new Set([...flags, ...cached.networkFlags]));
    const rebinding = cached.networkFlags.some((f) => f.includes(REBINDING_FLAG));
    const verdict = rebinding
      ? "SSRF_BLOCKED"
      : base.verdict === "OFFICIAL_SAFE" && cached.networkScoreBonus === 0
        ? "OFFICIAL_SAFE"
        : mergedScore >= 60
          ? "DANGEROUS_PHISHING"
          : mergedScore >= 28
            ? "SUSPICIOUS"
            : "LOW_RISK";
    return {
      domain,
      verdict,
      riskScore: mergedScore,
      riskLevel: riskLevelFromScore(mergedScore),
      ssrfBlocked: rebinding,
      impersonatedBrand: base.impersonatedBrand,
      networkMode: "CACHE_HIT",
      dns: cached.dns,
      tlsCertificate: cached.tlsCertificate,
      flags: mergedFlags,
    };
  }

  // 4. Thực hiện tra cứu DNS + TLS sống qua CircuitBreaker
  const live = await liveProbeBreaker.execute(
    () => probeLiveDnsAndTls(domain, base.verdict === "OFFICIAL_SAFE"),
    () => null,
  );

  if (!live) {
    return {
      domain,
      verdict: base.verdict,
      riskScore: score,
      riskLevel: base.riskLevel,
      ssrfBlocked: false,
      impersonatedBrand: base.impersonatedBrand,
      networkMode: "OFFLINE_FAST",
      dns: null,
      tlsCertificate: null,
      flags: [...flags, "Không thể kết nối mạng DNS/TLS — tự động fallback sang phân tích cục bộ (< 3ms)."],
    };
  }

  const mergedScore = clampRiskScore(score + live.networkScoreBonus);
  const mergedFlags = Array.from(new Set([...flags, ...live.networkFlags]));
  const verdict =
    live.networkFlags.some((f) => f.includes(REBINDING_FLAG))
      ? "SSRF_BLOCKED"
      : base.verdict === "OFFICIAL_SAFE" && live.networkScoreBonus === 0
        ? "OFFICIAL_SAFE"
        : mergedScore >= 60
          ? "DANGEROUS_PHISHING"
          : mergedScore >= 28
            ? "SUSPICIOUS"
            : "LOW_RISK";

  return {
    domain,
    verdict,
    riskScore: mergedScore,
    riskLevel: riskLevelFromScore(mergedScore),
    ssrfBlocked: verdict === "SSRF_BLOCKED",
    impersonatedBrand: base.impersonatedBrand,
    networkMode: "LIVE_DNS_TLS",
    dns: live.dns,
    tlsCertificate: live.tlsCertificate,
    flags: mergedFlags,
  };
}
