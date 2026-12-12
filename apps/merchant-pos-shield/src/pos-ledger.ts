import { EventEmitter } from "node:events";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CircuitBreaker, canonicalJson, maskAccountNumber, sha256HexSync } from "@hackathon/security-core";
import {
  buildVietQrPayload,
  computeAccountFingerprint,
  createPinHash,
  decodeVietQrPayload,
  lookupVnBank,
  verifyPinHash,
} from "./vietqr-registry";

const DEFAULT_WAL_PATH = join(fileURLToPath(new URL("..", import.meta.url)), ".cache", "pos-shield-wal.jsonl");
const SOC_CONTROL_URL = process.env.SOC_CONTROL_URL ?? "http://localhost:4004";
const socBreaker = new CircuitBreaker("pos-soc-4004", 3, 10_000);

export type PosOrderStatus =
  | "PENDING"
  | "VERIFIED_PAID"
  | "PARTIAL_PAID_MISMATCH"
  | "FAKE_BILL_BLOCKED"
  | "REPLAYED_RECEIPT"
  | "REFUND_TRAP_HOLD"
  | "EXPIRED";

export interface PosOrderRecord {
  orderCode: string;
  merchantId: string;
  itemsSummary: string;
  amountVnd: number;
  settledVnd: number;
  status: PosOrderStatus;
  vietQrPayload: string;
  bankBin: string;
  bankName: string;
  accountMasked: string;
  createdAt: string;
  expiresAt: string;
  settledAt?: string;
  bankTxRef?: string;
  fraudReason?: string;
}

export interface MerchantStandeeRecord {
  merchantId: string;
  merchantName: string;
  bankBin: string;
  bankName: string;
  accountNumber: string;
  accountMasked: string;
  accountName: string;
  qrPayload: string;
  fingerprintSha256: string;
  pinSalt: string;
  pinHashHex: string;
  registeredAt: string;
}

export interface HashChainEntry {
  seq: number;
  timestamp: string;
  eventType: string;
  merchantId: string;
  orderCode?: string;
  amountVnd?: number;
  summary: string;
  prevHash: string;
  entryHash: string;
}

export interface PosStreamEvent {
  type: "soundbox_paid" | "soundbox_alert" | "standee_hijack" | "order_created";
  timestamp: string;
  orderCode?: string;
  amountVnd?: number;
  status: string;
  title: string;
  speechText: string;
  severity: "INFO" | "WARN" | "CRITICAL";
  auditHash: string;
}

type WalRecord =
  | { kind: "STANDEE"; data: MerchantStandeeRecord }
  | { kind: "ORDER"; data: PosOrderRecord }
  | { kind: "IPN_TX"; txId: string; orderCode: string; amountVnd: number; seenAt: string }
  | { kind: "RECEIPT_HASH"; hash: string; orderCode: string; seenAt: string }
  | { kind: "LEDGER"; data: HashChainEntry };

export class PosLedgerEngine {
  public readonly emitter = new EventEmitter();
  private readonly walPath: string;
  private readonly standees = new Map<string, MerchantStandeeRecord>();
  private readonly orders = new Map<string, PosOrderRecord>();
  private readonly seenIpnTxIds = new Map<string, { orderCode: string; amountVnd: number; seenAt: string }>();
  private readonly seenReceiptHashes = new Map<string, { orderCode: string; seenAt: string }>();
  private readonly pinAttempts = new Map<string, { fails: number; lockedUntilMs: number | null }>();
  private chain: HashChainEntry[] = [];
  private metrics = {
    ordersCreated: 0,
    ipnVerified: 0,
    fakeBillsBlocked: 0,
    shortPaysBlocked: 0,
    replaysBlocked: 0,
    refundTrapsHeld: 0,
    standeeHijacksDetected: 0,
    socEscalations: 0,
  };

  constructor(walPath?: string) {
    this.walPath = walPath || process.env.POS_WAL_PATH || DEFAULT_WAL_PATH;
    this.replayWal();
    this.ensureDefaultDemoStandee();
  }

  private appendWal(rec: WalRecord): void {
    try {
      mkdirSync(dirname(this.walPath), { recursive: true });
      appendFileSync(this.walPath, `${JSON.stringify(rec)}\n`, "utf8");
    } catch {
      // non-fatal under restricted filesystem
    }
  }

  private replayWal(): void {
    if (!existsSync(this.walPath)) return;
    try {
      const lines = readFileSync(this.walPath, "utf8")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      for (const line of lines) {
        const rec = JSON.parse(line) as WalRecord;
        if (rec.kind === "STANDEE") {
          this.standees.set(rec.data.merchantId, rec.data);
        } else if (rec.kind === "ORDER") {
          this.orders.set(rec.data.orderCode, rec.data);
        } else if (rec.kind === "IPN_TX") {
          this.seenIpnTxIds.set(rec.txId, {
            orderCode: rec.orderCode,
            amountVnd: rec.amountVnd,
            seenAt: rec.seenAt,
          });
        } else if (rec.kind === "RECEIPT_HASH") {
          this.seenReceiptHashes.set(rec.hash, { orderCode: rec.orderCode, seenAt: rec.seenAt });
        } else if (rec.kind === "LEDGER") {
          this.chain.push(rec.data);
        }
      }
    } catch {
      // ignore corrupted trailing line during crash recovery
    }
  }

  private ensureDefaultDemoStandee(): void {
    const defaultId = "vietshield-coffee-hcm";
    if (this.standees.has(defaultId)) return;
    const defaultPin = process.env.POS_OWNER_PIN || "202688";
    const { salt, hashHex } = createPinHash(defaultPin);
    const bankBin = "970436"; // Vietcombank
    const accountNumber = "990000000101"; // ND13-safe simulated merchant account
    const qrPayload = buildVietQrPayload({
      bankBin,
      accountNumber,
      merchantName: "VIETSHIELD COFFEE HCM",
      merchantCity: "HO CHI MINH",
      isDynamic: false,
    });
    const rec: MerchantStandeeRecord = {
      merchantId: defaultId,
      merchantName: "Tiệm Cà Phê VietShield (Mô phỏng)",
      bankBin,
      bankName: lookupVnBank(bankBin)?.fullName ?? "Vietcombank",
      accountNumber,
      accountMasked: maskAccountNumber(accountNumber),
      accountName: "NGUYEN MINH QUAN (MO PHONG)",
      qrPayload,
      fingerprintSha256: computeAccountFingerprint(bankBin, accountNumber),
      pinSalt: salt,
      pinHashHex: hashHex,
      registeredAt: new Date().toISOString(),
    };
    this.standees.set(defaultId, rec);
    this.appendWal({ kind: "STANDEE", data: rec });
    this.appendLedgerEntry({
      eventType: "STANDEE_SEEDED",
      merchantId: defaultId,
      summary: `Khởi tạo Standee chính chủ ${rec.bankName} ${rec.accountMasked} (mô phỏng NĐ 13).`,
    });
  }

  public appendLedgerEntry(params: {
    eventType: string;
    merchantId: string;
    orderCode?: string;
    amountVnd?: number;
    summary: string;
  }): HashChainEntry {
    const prevHash = this.chain.length > 0 ? this.chain[this.chain.length - 1].entryHash : "0".repeat(64);
    const seq = this.chain.length + 1;
    const timestamp = new Date().toISOString();
    const core = {
      seq,
      timestamp,
      eventType: params.eventType,
      merchantId: params.merchantId,
      orderCode: params.orderCode ?? null,
      amountVnd: params.amountVnd ?? null,
      summary: params.summary,
      prevHash,
    };
    const entryHash = sha256HexSync(canonicalJson(core));
    const entry: HashChainEntry = {
      seq,
      timestamp,
      eventType: params.eventType,
      merchantId: params.merchantId,
      orderCode: params.orderCode,
      amountVnd: params.amountVnd,
      summary: params.summary,
      prevHash,
      entryHash,
    };
    this.chain.push(entry);
    this.appendWal({ kind: "LEDGER", data: entry });
    return entry;
  }

  public verifyHashChain(customEntries?: HashChainEntry[]): {
    valid: boolean;
    totalEntries: number;
    headHash: string;
    brokenAtSeq: number | null;
    reason?: string;
  } {
    const list = customEntries ?? this.chain;
    let prev = "0".repeat(64);
    for (const e of list) {
      if (e.prevHash !== prev) {
        return {
          valid: false,
          totalEntries: list.length,
          headHash: list.length ? list[list.length - 1].entryHash : prev,
          brokenAtSeq: e.seq,
          reason: `Liên kết prevHash bị gãy tại mục #${e.seq}.`,
        };
      }
      const recomputed = sha256HexSync(
        canonicalJson({
          seq: e.seq,
          timestamp: e.timestamp,
          eventType: e.eventType,
          merchantId: e.merchantId,
          orderCode: e.orderCode ?? null,
          amountVnd: e.amountVnd ?? null,
          summary: e.summary,
          prevHash: e.prevHash,
        }),
      );
      if (recomputed !== e.entryHash) {
        return {
          valid: false,
          totalEntries: list.length,
          headHash: list[list.length - 1].entryHash,
          brokenAtSeq: e.seq,
          reason: `Bản ghi #${e.seq} bị chỉnh sửa trái phép (SHA-256 không khớp).`,
        };
      }
      prev = e.entryHash;
    }
    return {
      valid: true,
      totalEntries: list.length,
      headHash: prev,
      brokenAtSeq: null,
    };
  }

  public registerOrUpdateStandee(params: {
    merchantId: string;
    merchantName: string;
    bankBin: string;
    accountNumber: string;
    accountName: string;
    ownerPin: string;
  }): {
    ok: boolean;
    statusCode: number;
    code: string;
    message: string;
    standee?: Omit<MerchantStandeeRecord, "pinSalt" | "pinHashHex" | "accountNumber">;
  } {
    const merchantId = params.merchantId.trim() || "vietshield-coffee-hcm";
    const bank = lookupVnBank(params.bankBin);
    if (!bank) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_BANK_BIN",
        message: "Mã BIN ngân hàng không nằm trong 15 ngân hàng VietQR được hỗ trợ.",
      };
    }

    // Check brute-force lock
    const attemptState = this.pinAttempts.get(merchantId) ?? { fails: 0, lockedUntilMs: null };
    if (attemptState.lockedUntilMs && Date.now() < attemptState.lockedUntilMs) {
      return {
        ok: false,
        statusCode: 423,
        code: "OWNER_PIN_LOCKED_BRUTEFORCE",
        message: "Owner PIN đã bị khóa 5 phút do nhập sai 3 lần liên tiếp.",
      };
    }

    const existing = this.standees.get(merchantId);
    if (existing) {
      const pinOk = verifyPinHash(params.ownerPin, existing.pinSalt, existing.pinHashHex);
      if (!pinOk) {
        attemptState.fails += 1;
        if (attemptState.fails >= 3) {
          attemptState.lockedUntilMs = Date.now() + 5 * 60_000;
          this.pinAttempts.set(merchantId, attemptState);
          this.appendLedgerEntry({
            eventType: "OWNER_PIN_BRUTEFORCE_LOCKED",
            merchantId,
            summary: "Khóa thay đổi Standee QR 5 phút sau 3 lần sai Owner PIN.",
          });
          return {
            ok: false,
            statusCode: 423,
            code: "OWNER_PIN_LOCKED_BRUTEFORCE",
            message: "Nhập sai Owner PIN 3 lần liên tiếp. Đã khóa bảo vệ 5 phút.",
          };
        }
        this.pinAttempts.set(merchantId, attemptState);
        return {
          ok: false,
          statusCode: 401,
          code: "INVALID_OWNER_PIN",
          message: `Owner PIN chưa đúng (${attemptState.fails}/3). Còn ${3 - attemptState.fails} lần thử.`,
        };
      }
      // Reset fails on success
      this.pinAttempts.set(merchantId, { fails: 0, lockedUntilMs: null });
    }

    const { salt, hashHex } = existing
      ? { salt: existing.pinSalt, hashHex: existing.pinHashHex }
      : createPinHash(params.ownerPin.trim() || process.env.POS_OWNER_PIN || "202688");

    const acctClean = params.accountNumber.replace(/\s+/g, "");
    const qrPayload = buildVietQrPayload({
      bankBin: bank.bin,
      accountNumber: acctClean,
      merchantName: params.merchantName,
      merchantCity: "VIETNAM",
      isDynamic: false,
    });

    const record: MerchantStandeeRecord = {
      merchantId,
      merchantName: params.merchantName.trim() || "Cửa hàng VietShield",
      bankBin: bank.bin,
      bankName: bank.fullName,
      accountNumber: acctClean,
      accountMasked: maskAccountNumber(acctClean),
      accountName: params.accountName.trim() || "CHU QUAN CHINH CHU",
      qrPayload,
      fingerprintSha256: computeAccountFingerprint(bank.bin, acctClean),
      pinSalt: salt,
      pinHashHex: hashHex,
      registeredAt: new Date().toISOString(),
    };
    this.standees.set(merchantId, record);
    this.appendWal({ kind: "STANDEE", data: record });
    this.appendLedgerEntry({
      eventType: "STANDEE_REGISTERED",
      merchantId,
      summary: `Chủ quán khóa Standee chính chủ: ${record.bankName} ${record.accountMasked} (${record.fingerprintSha256.slice(0, 12)}).`,
    });

    const { pinSalt: _s, pinHashHex: _h, accountNumber: _a, ...publicStandee } = record;
    return {
      ok: true,
      statusCode: 200,
      code: "STANDEE_LOCKED",
      message: `Đã khóa Standee chính chủ ${record.bankName} (${record.accountMasked}) bằng SHA-256.`,
      standee: publicStandee,
    };
  }

  public verifyStandeeQr(merchantId: string, scannedQrPayload: string): {
    status: "VERIFIED_AUTHENTIC" | "STANDEE_STICKER_HIJACK" | "INVALID_QR_CRC";
    hijackDetected: boolean;
    merchantId: string;
    expectedBank: string;
    expectedAccountMasked: string;
    scannedBank: string | null;
    scannedAccountMasked: string | null;
    crcValid: boolean;
    message: string;
    auditHash: string;
  } {
    const standee = this.getStandee(merchantId);
    const decoded = decodeVietQrPayload(scannedQrPayload);

    if (!decoded.crcValid || !decoded.isValidVietQr) {
      const entry = this.appendLedgerEntry({
        eventType: "STANDEE_INVALID_QR",
        merchantId: standee.merchantId,
        summary: `Quét Standee không hợp lệ CRC-16: ${decoded.warnings.join("; ")}`,
      });
      return {
        status: "INVALID_QR_CRC",
        hijackDetected: true,
        merchantId: standee.merchantId,
        expectedBank: standee.bankName,
        expectedAccountMasked: standee.accountMasked,
        scannedBank: decoded.bankName,
        scannedAccountMasked: decoded.accountMasked,
        crcValid: decoded.crcValid,
        message: decoded.warnings[0] ?? "Mã QR trên Standee bị lỗi cấu trúc hoặc sai CRC-16.",
        auditHash: entry.entryHash,
      };
    }

    const matched = decoded.accountFingerprintSha256 === standee.fingerprintSha256;
    if (!matched) {
      this.metrics.standeeHijacksDetected += 1;
      const entry = this.appendLedgerEntry({
        eventType: "STANDEE_STICKER_HIJACK",
        merchantId: standee.merchantId,
        summary: `BÁO ĐỘNG DÁN ĐÈ QR! Chính chủ=${standee.bankName} ${standee.accountMasked} nhưng quét ra ${decoded.bankName} ${decoded.accountMasked}.`,
      });
      this.broadcastEvent({
        type: "standee_hijack",
        timestamp: new Date().toISOString(),
        status: "STANDEE_STICKER_HIJACK",
        title: "Cảnh báo dán đè mã QR trên quầy thu ngân",
        speechText: `Cảnh báo khẩn cấp! Tem mã QR tại quầy đã bị kẻ gian dán đè bằng tài khoản ${decoded.bankName ?? "lạ"}. Vui lòng gỡ ngay lập tức.`,
        severity: "CRITICAL",
        auditHash: entry.entryHash,
      });
      this.escalateSocAsync({
        title: `[POS-SHIELD] Phát hiện dán đè Standee VietQR tại ${standee.merchantName}`,
        summary: `Kẻ gian dán đè QR ${decoded.bankName} (${decoded.accountMasked}) lên tài khoản chính chủ ${standee.bankName} (${standee.accountMasked}).`,
        auditHash: entry.entryHash,
      });

      return {
        status: "STANDEE_STICKER_HIJACK",
        hijackDetected: true,
        merchantId: standee.merchantId,
        expectedBank: standee.bankName,
        expectedAccountMasked: standee.accountMasked,
        scannedBank: decoded.bankName,
        scannedAccountMasked: decoded.accountMasked,
        crcValid: true,
        message: `Dừng lại. Phát hiện tem QR bị dán đè bằng tài khoản ${decoded.bankName} (${decoded.accountMasked}) thay vì chính chủ ${standee.bankName} (${standee.accountMasked}).`,
        auditHash: entry.entryHash,
      };
    }

    const entry = this.appendLedgerEntry({
      eventType: "STANDEE_SHIFT_CHECK_OK",
      merchantId: standee.merchantId,
      summary: `Kiểm tra đầu ca hợp lệ: trùng vân tay SHA-256 ${standee.bankName} ${standee.accountMasked}.`,
    });
    return {
      status: "VERIFIED_AUTHENTIC",
      hijackDetected: false,
      merchantId: standee.merchantId,
      expectedBank: standee.bankName,
      expectedAccountMasked: standee.accountMasked,
      scannedBank: decoded.bankName,
      scannedAccountMasked: decoded.accountMasked,
      crcValid: true,
      message: `Trùng khớp 100% tài khoản chính chủ ${standee.bankName} (${standee.accountMasked}). Quầy thu ngân sẵn sàng mở ca.`,
      auditHash: entry.entryHash,
    };
  }

  public getStandee(merchantId = "vietshield-coffee-hcm"): MerchantStandeeRecord {
    return this.standees.get(merchantId) ?? Array.from(this.standees.values())[0];
  }

  public getPublicStandee(merchantId = "vietshield-coffee-hcm") {
    const s = this.getStandee(merchantId);
    return {
      merchantId: s.merchantId,
      merchantName: s.merchantName,
      bankBin: s.bankBin,
      bankName: s.bankName,
      accountMasked: s.accountMasked,
      accountName: s.accountName,
      qrPayload: s.qrPayload,
      fingerprintSha256: s.fingerprintSha256,
      registeredAt: s.registeredAt,
    };
  }

  public saveOrder(order: PosOrderRecord, isNew = false): void {
    this.orders.set(order.orderCode, order);
    this.appendWal({ kind: "ORDER", data: order });
    if (isNew) this.metrics.ordersCreated += 1;
  }

  public importOrders(orders: PosOrderRecord[]): void {
    for (const o of orders) {
      if (!o || typeof o.orderCode !== "string" || typeof o.amountVnd !== "number") continue;
      this.orders.set(o.orderCode, { ...o, vietQrPayload: o.vietQrPayload || "" });
    }
  }

  public getOrder(orderCode: string): PosOrderRecord | undefined {
    const order = this.orders.get(orderCode);
    if (order && order.status === "PENDING" && Date.now() > Date.parse(order.expiresAt)) {
      order.status = "EXPIRED";
      this.saveOrder(order);
    }
    return order;
  }

  public listOrders(limit = 30): PosOrderRecord[] {
    return Array.from(this.orders.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  public hasSeenIpnTx(txId: string): boolean {
    return this.seenIpnTxIds.has(txId);
  }

  public recordIpnTx(txId: string, orderCode: string, amountVnd: number): void {
    const seenAt = new Date().toISOString();
    this.seenIpnTxIds.set(txId, { orderCode, amountVnd, seenAt });
    this.appendWal({ kind: "IPN_TX", txId, orderCode, amountVnd, seenAt });
  }

  public getSeenReceipt(hash: string): { orderCode: string; seenAt: string } | undefined {
    return this.seenReceiptHashes.get(hash);
  }

  public recordReceiptHash(hash: string, orderCode: string): void {
    const seenAt = new Date().toISOString();
    this.seenReceiptHashes.set(hash, { orderCode, seenAt });
    this.appendWal({ kind: "RECEIPT_HASH", hash, orderCode, seenAt });
  }

  public incrementMetric(key: keyof PosLedgerEngine["metrics"]): void {
    this.metrics[key] += 1;
  }

  public broadcastEvent(ev: PosStreamEvent): void {
    this.emitter.emit("pos_event", ev);
  }

  public getLedgerEntries(limit = 50): HashChainEntry[] {
    return this.chain.slice(-limit).reverse();
  }

  public buildShiftReport(format: "json" | "csv"): {
    contentType: string;
    body: string;
    reportHash: string;
  } {
    const allOrders = Array.from(this.orders.values());
    const verifiedRevenueVnd = allOrders
      .filter((o) => o.status === "VERIFIED_PAID")
      .reduce((sum, o) => sum + o.settledVnd, 0);
    const chainCheck = this.verifyHashChain();

    const summary = {
      generatedAt: new Date().toISOString(),
      merchant: this.getPublicStandee(),
      totals: {
        totalOrders: allOrders.length,
        verifiedPaidOrders: allOrders.filter((o) => o.status === "VERIFIED_PAID").length,
        verifiedRevenueVnd,
        fakeBillsBlocked: allOrders.filter((o) => o.status === "FAKE_BILL_BLOCKED").length,
        shortPayMismatches: allOrders.filter((o) => o.status === "PARTIAL_PAID_MISMATCH").length,
        replayedReceiptsBlocked: allOrders.filter((o) => o.status === "REPLAYED_RECEIPT").length,
        refundTrapsHeld: allOrders.filter((o) => o.status === "REFUND_TRAP_HOLD").length,
        standeeHijacksDetected: this.metrics.standeeHijacksDetected,
      },
      hashChain: chainCheck,
      orders: allOrders.slice(0, 100).map((o) => ({
        orderCode: o.orderCode,
        itemsSummary: o.itemsSummary,
        amountVnd: o.amountVnd,
        settledVnd: o.settledVnd,
        status: o.status,
        bankTxRef: o.bankTxRef ?? "",
        createdAt: o.createdAt,
      })),
    };

    const reportHash = sha256HexSync(canonicalJson(summary));

    if (format === "csv") {
      const header = "order_code,items,amount_vnd,settled_vnd,status,bank_tx_ref,created_at";
      const rows = summary.orders.map((o) =>
        [
          o.orderCode,
          `"${o.itemsSummary.replace(/"/g, '""')}"`,
          o.amountVnd,
          o.settledVnd,
          o.status,
          o.bankTxRef,
          o.createdAt,
        ].join(","),
      );
      const footer = `# REPORT_SHA256=${reportHash}\n# CHAIN_VALID=${chainCheck.valid}\n# CHAIN_HEAD=${chainCheck.headHash}`;
      return {
        contentType: "text/csv; charset=utf-8",
        body: [header, ...rows, footer].join("\n"),
        reportHash,
      };
    }

    return {
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify({ success: true, reportSha256: reportHash, data: summary }, null, 2),
      reportHash,
    };
  }

  public renderPrometheusMetrics(): string {
    const m = this.metrics;
    const chainCheck = this.verifyHashChain();
    return [
      "# HELP pos_shield_orders_created_total Total POS checkout orders generated",
      "# TYPE pos_shield_orders_created_total counter",
      `pos_shield_orders_created_total ${m.ordersCreated}`,
      "# HELP pos_shield_ipn_verified_total Total bank IPN settlements verified",
      "# TYPE pos_shield_ipn_verified_total counter",
      `pos_shield_ipn_verified_total ${m.ipnVerified}`,
      "# HELP pos_shield_fraud_blocked_total Fraudulent POS attempts blocked by category",
      "# TYPE pos_shield_fraud_blocked_total counter",
      `pos_shield_fraud_blocked_total{type="fake_bill"} ${m.fakeBillsBlocked}`,
      `pos_shield_fraud_blocked_total{type="short_pay"} ${m.shortPaysBlocked}`,
      `pos_shield_fraud_blocked_total{type="replay_receipt"} ${m.replaysBlocked}`,
      `pos_shield_fraud_blocked_total{type="refund_trap"} ${m.refundTrapsHeld}`,
      `pos_shield_fraud_blocked_total{type="standee_hijack"} ${m.standeeHijacksDetected}`,
      "# HELP pos_shield_ledger_entries_total Total SHA-256 hash-chain entries",
      "# TYPE pos_shield_ledger_entries_total gauge",
      `pos_shield_ledger_entries_total ${this.chain.length}`,
      "# HELP pos_shield_ledger_valid Hash chain verification integrity (1=valid, 0=tampered)",
      "# TYPE pos_shield_ledger_valid gauge",
      `pos_shield_ledger_valid ${chainCheck.valid ? 1 : 0}`,
      "# HELP pos_shield_soc_escalations_total CRITICAL POS incidents sent to SOC :4004",
      "# TYPE pos_shield_soc_escalations_total counter",
      `pos_shield_soc_escalations_total ${m.socEscalations}`,
      "",
    ].join("\n");
  }

  public escalateSocAsync(params: { title: string; summary: string; auditHash: string }): void {
    this.metrics.socEscalations += 1;
    void socBreaker
      .execute(
        async () => {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 900);
          try {
            await fetch(`${SOC_CONTROL_URL}/api/soc/cases`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                title: params.title,
                severity: "CRITICAL",
                source: "merchant-pos-shield-4008",
                summary: params.summary,
                evidenceSha256: params.auditHash,
              }),
              signal: controller.signal,
            });
          } finally {
            clearTimeout(timer);
          }
        },
        () => undefined,
      )
      .catch(() => undefined);
  }
}

export const posLedger = new PosLedgerEngine();
