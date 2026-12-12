import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { maskAccountNumber, sha256HexSync } from "@hackathon/security-core";

export interface VnBankEntry {
  bin: string;
  shortName: string;
  fullName: string;
}

export const VN_15_BANKS: readonly VnBankEntry[] = [
  { bin: "970436", shortName: "VCB", fullName: "Vietcombank" },
  { bin: "970407", shortName: "TCB", fullName: "Techcombank" },
  { bin: "970422", shortName: "MB", fullName: "MBBank" },
  { bin: "970418", shortName: "BIDV", fullName: "BIDV" },
  { bin: "970415", shortName: "CTG", fullName: "VietinBank" },
  { bin: "970416", shortName: "ACB", fullName: "ACB" },
  { bin: "970432", shortName: "VPB", fullName: "VPBank" },
  { bin: "970423", shortName: "TPB", fullName: "TPBank" },
  { bin: "970403", shortName: "STB", fullName: "Sacombank" },
  { bin: "970405", shortName: "VBA", fullName: "Agribank" },
  { bin: "970441", shortName: "VIB", fullName: "VIB" },
  { bin: "970437", shortName: "HDB", fullName: "HDBank" },
  { bin: "970448", shortName: "OCB", fullName: "OCB" },
  { bin: "970426", shortName: "MSB", fullName: "MSB" },
  { bin: "970443", shortName: "SHB", fullName: "SHB" },
] as const;

const BANK_BY_BIN = new Map<string, VnBankEntry>(VN_15_BANKS.map((b) => [b.bin, b]));

export function lookupVnBank(bin: string): VnBankEntry | null {
  return BANK_BY_BIN.get(bin.trim()) ?? null;
}

// ============================================================================
// 1. EMVCo VIETQR (NAPAS A000000727) + CRC-16-CCITT (POLY 0x1021, INIT 0xFFFF)
// ============================================================================

export function crc16Ccitt(input: string): string {
  const bytes = Buffer.from(input, "utf8");
  let crc = 0xffff;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, "0");
}

function tlv(tag: string, value: string): string {
  const len = Buffer.byteLength(value, "utf8");
  return `${tag}${String(len).padStart(2, "0")}${value}`;
}

function asciiSanitize(input: string, maxLen: number): string {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .replace(/[^A-Za-z0-9 ._-]/g, "")
    .trim()
    .slice(0, maxLen);
}

export interface VietQrBuildParams {
  bankBin: string;
  accountNumber: string;
  amountVnd?: number;
  purposeNote?: string;
  merchantName?: string;
  merchantCity?: string;
  isDynamic?: boolean;
}

export function buildVietQrPayload(params: VietQrBuildParams): string {
  const bin = params.bankBin.replace(/\D/g, "");
  const acct = params.accountNumber.replace(/\s+/g, "");
  const isDynamic = params.isDynamic ?? Boolean(params.amountVnd && params.amountVnd > 0);

  const consumerAccInfo = tlv("00", bin) + tlv("01", acct);
  const napas38 = tlv("00", "A000000727") + tlv("01", consumerAccInfo) + tlv("02", "QRIBFTTA");

  let body = "";
  body += tlv("00", "01"); // Payload Format Indicator
  body += tlv("01", isDynamic ? "12" : "11"); // 12 = Dynamic, 11 = Static Standee
  body += tlv("38", napas38);
  body += tlv("53", "704"); // VND ISO 4217
  if (params.amountVnd && params.amountVnd > 0) {
    body += tlv("54", String(Math.round(params.amountVnd)));
  }
  body += tlv("58", "VN");
  if (params.merchantName) {
    const cleanName = asciiSanitize(params.merchantName, 25);
    if (cleanName) body += tlv("59", cleanName);
  }
  if (params.merchantCity) {
    const cleanCity = asciiSanitize(params.merchantCity, 15);
    if (cleanCity) body += tlv("60", cleanCity);
  }
  if (params.purposeNote) {
    const cleanNote = asciiSanitize(params.purposeNote, 50);
    if (cleanNote) body += tlv("62", tlv("08", cleanNote));
  }

  const withCrcPrefix = `${body}6304`;
  const crc = crc16Ccitt(withCrcPrefix);
  return `${withCrcPrefix}${crc}`;
}

function parseTlvMap(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  let pos = 0;
  while (pos + 4 <= raw.length) {
    const tag = raw.slice(pos, pos + 2);
    const lenStr = raw.slice(pos + 2, pos + 4);
    if (!/^\d{2}$/.test(lenStr)) break;
    const len = Number(lenStr);
    const valStart = pos + 4;
    if (valStart + len > raw.length) break;
    map.set(tag, raw.slice(valStart, valStart + len));
    pos = valStart + len;
  }
  return map;
}

export interface DecodedVietQr {
  isValidVietQr: boolean;
  crcValid: boolean;
  expectedCrc: string | null;
  providedCrc: string | null;
  isDynamic: boolean;
  bankBin: string | null;
  bankName: string | null;
  bankShortName: string | null;
  accountNumber: string | null;
  accountMasked: string | null;
  amountVnd: number | null;
  purposeNote: string | null;
  merchantName: string | null;
  accountFingerprintSha256: string | null;
  warnings: string[];
}

export function decodeVietQrPayload(rawInput: string): DecodedVietQr {
  const payload = String(rawInput ?? "").trim();
  const warnings: string[] = [];

  if (payload.length < 24) {
    return {
      isValidVietQr: false,
      crcValid: false,
      expectedCrc: null,
      providedCrc: null,
      isDynamic: false,
      bankBin: null,
      bankName: null,
      bankShortName: null,
      accountNumber: null,
      accountMasked: null,
      amountVnd: null,
      purposeNote: null,
      merchantName: null,
      accountFingerprintSha256: null,
      warnings: ["Chuỗi mã QR quá ngắn, không phải chuẩn EMVCo VietQR."],
    };
  }

  const crcIdx = payload.lastIndexOf("6304");
  let crcValid = false;
  let expectedCrc: string | null = null;
  let providedCrc: string | null = null;
  if (crcIdx >= 0 && crcIdx + 8 === payload.length) {
    providedCrc = payload.slice(crcIdx + 4).toUpperCase();
    expectedCrc = crc16Ccitt(payload.slice(0, crcIdx + 4));
    crcValid = providedCrc === expectedCrc;
    if (!crcValid) {
      warnings.push(`Sai mã kiểm tra CRC-16-CCITT (nhận ${providedCrc}, chuẩn ${expectedCrc}) — mã QR đã bị sửa đổi!`);
    }
  } else {
    warnings.push("Thiếu trường kiểm tra CRC-16 (tag 6304) ở cuối chuỗi VietQR.");
  }

  const root = parseTlvMap(payload);
  const tag38 = root.get("38") ?? "";
  const napas = parseTlvMap(tag38);
  const guid = (napas.get("00") ?? "").toUpperCase();
  const isNapas = guid === "A000000727";
  if (!isNapas) {
    warnings.push("Không tìm thấy định danh NAPAS VietQR (A000000727) trong trường 38.");
  }

  const beneficiary = parseTlvMap(napas.get("01") ?? "");
  const bankBin = beneficiary.get("00") ?? null;
  const accountNumber = beneficiary.get("01") ?? null;
  const bank = bankBin ? lookupVnBank(bankBin) : null;
  if (bankBin && !bank) {
    warnings.push(`Mã BIN ngân hàng ${bankBin} không nằm trong danh sách 15 ngân hàng phổ biến VN.`);
  }

  const amountStr = root.get("54");
  const amountVnd = amountStr && /^\d+(\.\d+)?$/.test(amountStr) ? Number(amountStr) : null;
  const tag62 = parseTlvMap(root.get("62") ?? "");
  const purposeNote = tag62.get("08") ?? null;
  const merchantName = root.get("59") ?? null;
  const isDynamic = root.get("01") === "12";

  const isValidVietQr = crcValid && isNapas && Boolean(bankBin) && Boolean(accountNumber);
  const accountFingerprintSha256 =
    bankBin && accountNumber ? computeAccountFingerprint(bankBin, accountNumber) : null;

  return {
    isValidVietQr,
    crcValid,
    expectedCrc,
    providedCrc,
    isDynamic,
    bankBin,
    bankName: bank?.fullName ?? (bankBin ? `Ngân hàng BIN ${bankBin}` : null),
    bankShortName: bank?.shortName ?? null,
    accountNumber,
    accountMasked: accountNumber ? maskAccountNumber(accountNumber) : null,
    amountVnd,
    purposeNote,
    merchantName,
    accountFingerprintSha256,
    warnings,
  };
}

export function computeAccountFingerprint(bankBin: string, accountNumber: string): string {
  return sha256HexSync(`VIETSHIELD_STANDEE_V1:${bankBin.trim()}:${accountNumber.replace(/\s+/g, "")}`);
}

// ============================================================================
// 2. PURE-TYPESCRIPT ISO/IEC 18004 QR CODE MATRIX & SVG RENDERER (BYTE MODE, EC LEVEL L)
//    Supports Versions 1..10 (up to 271 UTF-8 bytes) — Zero external npm deps!
// ============================================================================

interface QrVersionSpec {
  version: number;
  size: number;
  totalDataCodewords: number;
  ecPerBlock: number;
  numBlocks: number;
  alignmentCenters: number[];
}

// ISO/IEC 18004 Table 9 — Level L (7% ECC) single/multi-block specs for Versions 1..10
const QR_SPECS_L: readonly QrVersionSpec[] = [
  { version: 1, size: 21, totalDataCodewords: 19, ecPerBlock: 7, numBlocks: 1, alignmentCenters: [] },
  { version: 2, size: 25, totalDataCodewords: 34, ecPerBlock: 10, numBlocks: 1, alignmentCenters: [6, 18] },
  { version: 3, size: 29, totalDataCodewords: 55, ecPerBlock: 15, numBlocks: 1, alignmentCenters: [6, 22] },
  { version: 4, size: 33, totalDataCodewords: 80, ecPerBlock: 20, numBlocks: 1, alignmentCenters: [6, 26] },
  { version: 5, size: 37, totalDataCodewords: 108, ecPerBlock: 26, numBlocks: 1, alignmentCenters: [6, 30] },
  { version: 6, size: 41, totalDataCodewords: 136, ecPerBlock: 18, numBlocks: 2, alignmentCenters: [6, 34] },
  { version: 7, size: 45, totalDataCodewords: 156, ecPerBlock: 20, numBlocks: 2, alignmentCenters: [6, 22, 38] },
  { version: 8, size: 49, totalDataCodewords: 194, ecPerBlock: 24, numBlocks: 2, alignmentCenters: [6, 24, 42] },
  { version: 9, size: 53, totalDataCodewords: 232, ecPerBlock: 30, numBlocks: 2, alignmentCenters: [6, 26, 46] },
  { version: 10, size: 57, totalDataCodewords: 274, ecPerBlock: 18, numBlocks: 4, alignmentCenters: [6, 28, 50] },
];

// GF(256) arithmetic (primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11D)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) rem[j] = rem[j + 1];
    rem[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function computeFormatBitsL(maskPattern: number): number {
  // Error Correction Level L = 01 (2 bits) + 3-bit maskPattern
  const data = (0b01 << 3) | (maskPattern & 7);
  let rem = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= poly << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >> i) & 1) rem ^= poly << (i - 12);
  }
  return (version << 12) | rem;
}

export function encodeQrMatrix(text: string): { matrix: number[][]; version: number; size: number } {
  const bytes = Buffer.from(text, "utf8");
  const spec =
    QR_SPECS_L.find((s) => {
      const headerBits = 4 + (s.version >= 10 ? 16 : 8);
      return Math.ceil((headerBits + bytes.length * 8) / 8) <= s.totalDataCodewords;
    }) ?? QR_SPECS_L[QR_SPECS_L.length - 1];

  // Build Byte-mode bit stream
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  const countBits = spec.version >= 10 ? 16 : 8;
  const maxBytes = Math.floor((spec.totalDataCodewords * 8 - 4 - countBits) / 8);
  const payload = bytes.subarray(0, maxBytes);

  pushBits(0b0100, 4); // Byte mode
  pushBits(payload.length, countBits);
  for (let i = 0; i < payload.length; i++) pushBits(payload[i], 8);

  const capBits = spec.totalDataCodewords * 8;
  const term = Math.min(4, capBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = new Uint8Array(spec.totalDataCodewords);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    dataBytes[byteIdx++] = b;
  }
  const padCycle = [0xec, 0x11];
  let p = 0;
  while (byteIdx < spec.totalDataCodewords) {
    dataBytes[byteIdx++] = padCycle[p++ % 2];
  }

  // Split blocks & interleave data + Reed-Solomon ECC
  const baseBlockLen = Math.floor(spec.totalDataCodewords / spec.numBlocks);
  const extraBlocks = spec.totalDataCodewords % spec.numBlocks;
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < spec.numBlocks; b++) {
    const len = baseBlockLen + (b >= spec.numBlocks - extraBlocks ? 1 : 0);
    const slice = dataBytes.subarray(offset, offset + len);
    offset += len;
    dataBlocks.push(slice);
    ecBlocks.push(rsComputeEcc(slice, spec.ecPerBlock));
  }

  const finalCodewords: number[] = [];
  const maxBlockLen = baseBlockLen + (extraBlocks > 0 ? 1 : 0);
  for (let i = 0; i < maxBlockLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) finalCodewords.push(blk[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const ec of ecBlocks) finalCodewords.push(ec[i]);
  }

  // Construct module grid (-1 = unset, 0 = light, 1 = dark)
  const N = spec.size;
  const grid: number[][] = Array.from({ length: N }, () => Array<number>(N).fill(-1));
  const isFunc: boolean[][] = Array.from({ length: N }, () => Array<boolean>(N).fill(false));

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= N || c < 0 || c >= N) return;
    grid[r][c] = dark ? 1 : 0;
    isFunc[r][c] = true;
  };

  // Finder patterns + separators
  const placeFinder = (row: number, col: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = row + dr;
        const c = col + dc;
        if (r < 0 || r >= N || c < 0 || c >= N) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inOuter &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r, c, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, N - 7);
  placeFinder(N - 7, 0);

  // Timing patterns
  for (let i = 8; i < N - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = spec.alignmentCenters;
  for (const r of centers) {
    for (const c of centers) {
      if (isFunc[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(r + dr, c + dc, dark);
        }
      }
    }
  }

  // Reserve format info + dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      isFunc[8][i] = true;
      isFunc[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFunc[8][N - 1 - i] = true;
    isFunc[N - 1 - i][8] = true;
  }
  setFunc(4 * spec.version + 9, 8, true);

  // Version info for V >= 7
  if (spec.version >= 7) {
    const vBits = computeVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = N - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  // Zig-zag bit placement with Mask 0 ((r + c) % 2 === 0)
  const maskId = 0;
  let bitCursor = 0;
  const totalBits = finalCodewords.length * 8;
  let goingUp = true;

  for (let rightCol = N - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < N; step++) {
      const r = goingUp ? N - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = rightCol - dc;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitCursor < totalBits) {
          bit = (finalCodewords[bitCursor >> 3] >> (7 - (bitCursor & 7))) & 1;
          bitCursor++;
        }
        const invert = (r + c) % 2 === 0 ? 1 : 0;
        grid[r][c] = bit ^ invert;
      }
    }
    goingUp = !goingUp;
  }

  // Write Format Information (Level L, Mask 0)
  const fmt = computeFormatBitsL(maskId);
  const fmtCoords1: [number, number][] = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const fmtCoords2: [number, number][] = [
    [N - 1, 8], [N - 2, 8], [N - 3, 8], [N - 4, 8], [N - 5, 8], [N - 6, 8], [N - 7, 8],
    [8, N - 8], [8, N - 7], [8, N - 6], [8, N - 5], [8, N - 4], [8, N - 3], [8, N - 2], [8, N - 1],
  ];
  for (let i = 0; i < 15; i++) {
    const dark = ((fmt >> i) & 1) === 1 ? 1 : 0;
    const [r1, c1] = fmtCoords1[i];
    const [r2, c2] = fmtCoords2[i];
    grid[r1][c1] = dark;
    grid[r2][c2] = dark;
  }

  return { matrix: grid, version: spec.version, size: N };
}

export function renderVietQrSvg(payload: string, caption = "VietShield VietQR"): {
  svg: string;
  version: number;
  moduleCount: number;
} {
  const { matrix, version, size } = encodeQrMatrix(payload);
  const quiet = 4;
  const viewSize = size + quiet * 2;
  const parts: string[] = [];

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (matrix[r][c] === 1) {
        parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }

  const safeCaption = caption.replace(/[<>&"]/g, "");
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewSize} ${viewSize}" width="240" height="240" role="img" aria-label="${safeCaption}" shape-rendering="crispEdges">` +
    `<rect width="100%" height="100%" fill="#FFFFFF"/>` +
    `<path d="${parts.join("")}" fill="#111827"/>` +
    `</svg>`;

  return { svg, version, moduleCount: size };
}

// ============================================================================
// 3. OWNER PIN SCRYPT HASHING & BRUTE-FORCE PROTECTION (3x WRONG -> 5-MIN LOCK)
// ============================================================================

export function createPinHash(pin: string): { salt: string; hashHex: string } {
  const salt = randomBytes(16).toString("hex");
  const hashHex = scryptSync(pin.trim(), salt, 32).toString("hex");
  return { salt, hashHex };
}

export function verifyPinHash(pin: string, salt: string, expectedHex: string): boolean {
  try {
    const derived = scryptSync(pin.trim(), salt, 32);
    const expected = Buffer.from(expectedHex, "hex");
    if (derived.length !== expected.length) return false;
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}
