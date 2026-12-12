import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { riskLevelFromScore } from "@hackathon/security-core";
import { IntelInputError, canonicalIndicator, lookupIndicator } from "./community-threat-registry";
import { verdictFromScore } from "./mule-velocity-shield";

/**
 * Phân tích đồ thị dòng tiền có hướng, có trọng số và thời gian, trên một đoạn sổ cái.
 * Luật minh bạch, không học máy. Chỉ thấy các giao dịch được gửi lên: dòng tiền đi qua ngân hàng khác,
 * tiền mặt hoặc tiền mã hóa nằm ngoài tầm quan sát.
 */

const MINUTE = 60_000;
const FAN_IN_SOURCES = 4;
const FAN_IN_WINDOW_MS = 30 * MINUTE;
const FAN_IN_DRAIN_MS = 60 * MINUTE;
const FAN_IN_DRAIN_RATIO = 0.5;
const PASS_THROUGH_WINDOW_MS = 5 * MINUTE;
const PASS_THROUGH_RATIO = 0.8;
// Chuyển khoản sinh hoạt nhỏ (trả tiền ăn, chia tiền nhà) thường vào rồi ra ngay.
const MIN_LAYERING_VND = 5_000_000;
const SPLIT_MIN_VND = 6_000_000;
const SPLIT_MAX_VND = 9_999_999;
const SPLIT_RELAYS = 3;
const SPLIT_WINDOW_MS = 30 * MINUTE;
const SPLIT_RELAY_MS = 60 * MINUTE;
const DISBURSEMENT_RECIPIENTS = 10;
const CYCLE_WINDOW_MS = 24 * 60 * MINUTE;
const CYCLE_FAST_MS = 60 * MINUTE;
const CYCLE_MAX_LENGTH = 6;
const CYCLE_CONSERVATION = 0.7;
// Sổ cái dày đặc có thể làm số đường đi tăng theo cấp số nhân.
const STEP_BUDGET = 500_000;
const MAX_TRANSACTIONS = 5_000;
const MAX_FINDINGS = 100;

export type FlowPattern = "FAN_IN_HUB" | "RAPID_PASS_THROUGH" | "SMURFING_SPLIT" | "CIRCULAR_WASH";

export interface LedgerTransaction {
  id: string;
  fromAccount: string;
  toAccount: string;
  amountVnd: number;
  timestampMs: number;
}

export interface FlowFinding {
  pattern: FlowPattern;
  severity: "MEDIUM" | "HIGH";
  totalVnd: number;
  transactionIds: string[];
  /** Chuỗi tài khoản đã che theo hướng dòng tiền; nhóm nhiều tài khoản cùng tầng ghép bằng " + ". */
  moneyPath: string[];
  explanation: string;
}

export interface FlaggedAccount {
  accountMasked: string;
  accountHash: string;
  patterns: FlowPattern[];
}

export interface FlowAnalysisResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  transactionCount: number;
  accountCount: number;
  findings: FlowFinding[];
  /** Đề xuất cho chuyên viên, không phải lệnh tự động: chỉ gồm tài khoản trong phát hiện mức HIGH. */
  freezeCandidates: FlaggedAccount[];
  reviewAccounts: FlaggedAccount[];
  /** Hoạt động tập trung nhưng chưa đủ dấu hiệu, ví dụ cửa hàng đông khách hoặc công ty chi lương. */
  observations: string[];
  /** true khi đồ thị quá dày nên dừng sớm: có thể còn mẫu chưa tìm thấy, hãy chia nhỏ sổ cái. */
  searchTruncated: boolean;
}

interface Tx {
  id: string;
  from: string;
  to: string;
  amount: number;
  at: number;
}

interface RawFinding extends Omit<FlowFinding, "moneyPath"> {
  path: string[][];
  suspects: string[];
}

const vnd = (amount: number) => `${amount.toLocaleString("vi-VN")}đ`;
const sum = (txs: readonly Tx[]) => txs.reduce((total, t) => total + t.amount, 0);
const distinct = (values: readonly string[]) => [...new Set(values)];

function parseLedger(input: unknown): Tx[] {
  if (!Array.isArray(input) || input.length === 0 || input.length > MAX_TRANSACTIONS) {
    throw new IntelInputError("INVALID_LEDGER", `Trường 'transactions' phải là mảng 1-${MAX_TRANSACTIONS} giao dịch.`);
  }
  const ids = new Set<string>();
  const txs = input.map((raw: Partial<LedgerTransaction> | null): Tx => {
    if (typeof raw?.id !== "string" || !/^[\w.:-]{1,64}$/.test(raw.id) || ids.has(raw.id)) {
      throw new IntelInputError("INVALID_LEDGER", "Mỗi giao dịch cần 'id' duy nhất (1-64 ký tự chữ, số, _ . : -).");
    }
    ids.add(raw.id);
    if (!Number.isSafeInteger(raw.amountVnd) || raw.amountVnd! <= 0 || raw.amountVnd! > 1e15) {
      throw new IntelInputError("INVALID_AMOUNT", "Số tiền 'amountVnd' phải là số nguyên dương (VND).");
    }
    if (!Number.isSafeInteger(raw.timestampMs) || raw.timestampMs! < 0) {
      throw new IntelInputError("INVALID_TIMESTAMP", "Trường 'timestampMs' phải là số mili giây nguyên không âm.");
    }
    return {
      id: raw.id,
      from: canonicalIndicator(raw.fromAccount as string, "BANK_ACCOUNT"),
      to: canonicalIndicator(raw.toAccount as string, "BANK_ACCOUNT"),
      amount: raw.amountVnd!,
      at: raw.timestampMs!,
    };
  });
  // Tự chuyển cho chính mình không làm dịch chuyển tiền.
  return txs.filter((t) => t.from !== t.to).sort((a, b) => a.at - b.at);
}

function groupBy(txs: readonly Tx[], key: (t: Tx) => string): Map<string, Tx[]> {
  const groups = new Map<string, Tx[]>();
  for (const t of txs) {
    const list = groups.get(key(t));
    if (list) list.push(t);
    else groups.set(key(t), [t]);
  }
  return groups;
}

class FlowGraph {
  private readonly incoming: Map<string, Tx[]>;
  private readonly outgoing: Map<string, Tx[]>;
  readonly findings: RawFinding[] = [];
  readonly observations: string[] = [];
  searchTruncated = false;
  private steps = 0;
  /** Phần tiền thực sự chuyển tiếp của mỗi giao dịch, đã trừ hoàn tiền. */
  private readonly forwarded = new Map<Tx, number>();

  constructor(
    private readonly txs: readonly Tx[],
    private readonly label: (account: string) => string,
  ) {
    this.incoming = groupBy(txs, (t) => t.to);
    this.outgoing = groupBy(txs, (t) => t.from);
    for (const [account, payments] of this.outgoing) this.markRefunds(account, payments);
  }

  /** Trả tiền cho người từng chuyển đến, tối đa bằng số đã nhận từ họ, là hoàn tiền hoặc trả nợ. */
  private markRefunds(account: string, payments: readonly Tx[]): void {
    const owed = new Map<string, number>();
    const received = this.incoming.get(account) ?? [];
    let next = 0;
    for (const payment of payments) {
      for (; next < received.length && received[next].at <= payment.at; next++) {
        owed.set(received[next].from, (owed.get(received[next].from) ?? 0) + received[next].amount);
      }
      const refund = Math.min(payment.amount, owed.get(payment.to) ?? 0);
      if (refund > 0) owed.set(payment.to, owed.get(payment.to)! - refund);
      this.forwarded.set(payment, payment.amount - refund);
    }
  }

  private overBudget(cost: number): boolean {
    this.steps += cost;
    if (this.steps > STEP_BUDGET) this.searchTruncated = true;
    return this.searchTruncated;
  }

  private out(account: string, from: number, to: number): Tx[] {
    return (this.outgoing.get(account) ?? []).filter((t) => t.at >= from && t.at <= to);
  }

  /** Các lệnh chuyển tiếp khoản vừa nhận, không tính phần hoàn tiền. */
  private relayOf(received: Tx, windowMs: number): Tx[] | null {
    const onward = this.out(received.to, received.at, received.at + windowMs).filter((t) => this.forwarded.get(t)! > 0);
    return onward.reduce((total, t) => total + this.forwarded.get(t)!, 0) >= received.amount * PASS_THROUGH_RATIO ? onward : null;
  }

  /**
   * Chi hàng loạt (lương, hoa hồng): nhiều người nhận và hầu như không ai chuyển tiếp ngay.
   * Nếu người nhận đồng loạt chuyển tiếp thì đó là phân tán tiền, không phải chi lương.
   */
  private isDisbursement(payments: readonly Tx[]): boolean {
    if (distinct(payments.map((t) => t.to)).length < DISBURSEMENT_RECIPIENTS) return false;
    const relays = payments.filter((t) => this.relayOf(t, SPLIT_RELAY_MS) !== null).length;
    return relays < payments.length * 0.2;
  }

  detectFanIn(): void {
    for (const [hub, received] of this.incoming) {
      let best: Tx[] = [];
      let start = 0;
      const sources = new Map<string, number>();
      received.forEach((t, end) => {
        sources.set(t.from, (sources.get(t.from) ?? 0) + 1);
        while (t.at - received[start].at > FAN_IN_WINDOW_MS) {
          const from = received[start++].from;
          const left = sources.get(from)! - 1;
          if (left === 0) sources.delete(from);
          else sources.set(from, left);
        }
        if (sources.size >= FAN_IN_SOURCES && end - start + 1 > best.length) best = received.slice(start, end + 1);
      });
      if (best.length === 0) continue;

      const senders = distinct(best.map((t) => t.from));
      const total = sum(best);
      const drained = this.out(hub, best[0].at, best[best.length - 1].at + FAN_IN_DRAIN_MS).filter((t) => !senders.includes(t.to));
      const ratio = sum(drained) / total;
      // Nhận từ nhiều người là chuyện thường của cửa hàng; chỉ là tài khoản trung gian khi tiền bị đẩy đi tiếp.
      if (total < MIN_LAYERING_VND || ratio < FAN_IN_DRAIN_RATIO || this.isDisbursement(drained)) {
        this.observations.push(
          `${this.label(hub)} nhận ${vnd(total)} từ ${senders.length} nguồn trong 30 phút, chưa thấy dấu hiệu đẩy tiền đi bất thường.`,
        );
        continue;
      }
      this.findings.push({
        pattern: "FAN_IN_HUB",
        severity: "HIGH",
        totalVnd: total,
        transactionIds: [...best, ...drained].map((t) => t.id),
        path: [senders, [hub], distinct(drained.map((t) => t.to))],
        suspects: [hub],
        explanation: `${senders.length} nguồn chuyển ${vnd(total)} vào ${this.label(hub)} trong 30 phút, sau đó ${Math.round(Math.min(1, ratio) * 100)}% bị đẩy sang tài khoản khác trong vòng 60 phút.`,
      });
    }
  }

  detectPassThrough(): void {
    const passers = new Map<string, { lots: Tx[]; onward: Tx[]; moved: number }>();
    for (const [account, received] of this.incoming) {
      const lots = received.map((tx) => ({ tx, left: tx.amount, onward: [] as Tx[] }));
      // Mỗi đồng tiền ra chỉ được gán cho một khoản tiền vào, tránh tính trùng khi có nhiều khoản vào sát nhau.
      for (const payment of this.outgoing.get(account) ?? []) {
        let remaining = this.forwarded.get(payment)!;
        for (const lot of lots) {
          if (remaining === 0 || lot.tx.at > payment.at) break;
          if (lot.left === 0 || payment.at - lot.tx.at >= PASS_THROUGH_WINDOW_MS) continue;
          const used = Math.min(lot.left, remaining);
          lot.left -= used;
          remaining -= used;
          lot.onward.push(payment);
        }
      }
      const passed = lots.filter((lot) => lot.tx.amount - lot.left >= lot.tx.amount * PASS_THROUGH_RATIO);
      const moved = passed.reduce((total, lot) => total + lot.tx.amount - lot.left, 0);
      if (moved < MIN_LAYERING_VND) continue;
      const onward = [...new Set(passed.flatMap((lot) => lot.onward))];
      if (this.isDisbursement(onward)) {
        this.observations.push(`${this.label(account)} chi ${vnd(sum(onward))} cho ${distinct(onward.map((t) => t.to)).length} người nhận, giống chi lương hàng loạt.`);
        continue;
      }
      passers.set(account, { lots: passed.map((lot) => lot.tx), onward, moved });
    }

    for (const [account, { lots, onward, moved }] of passers) {
      const senders = distinct(lots.map((t) => t.from));
      const targets = distinct(onward.map((t) => t.to));
      const chained = [...senders, ...targets].some((other) => passers.has(other));
      const severity = chained || senders.length >= 2 ? "HIGH" : "MEDIUM";
      this.findings.push({
        pattern: "RAPID_PASS_THROUGH",
        severity,
        totalVnd: moved,
        transactionIds: [...lots, ...onward].map((t) => t.id),
        path: [senders, [account], targets],
        suspects: [account],
        explanation:
          `${this.label(account)} nhận ${vnd(sum(lots))} rồi chuyển tiếp ${vnd(moved)} trong chưa đầy 5 phút` +
          (chained ? ", nối tiếp với tài khoản trung chuyển khác (nhiều tầng)." : senders.length >= 2 ? `, từ ${senders.length} nguồn khác nhau.` : ". Một lần đơn lẻ có thể là giao dịch thật, cần xác minh."),
      });
    }
  }

  detectSmurfingSplit(): void {
    const relayCache = new Map<Tx, Tx[] | null>();
    const relayOf = (piece: Tx) => {
      if (!relayCache.has(piece)) relayCache.set(piece, this.relayOf(piece, SPLIT_RELAY_MS));
      return relayCache.get(piece)!;
    };
    for (const [source, sent] of this.outgoing) {
      const pieces = sent.filter((t) => t.amount >= SPLIT_MIN_VND && t.amount <= SPLIT_MAX_VND);
      let best: { batch: Tx[]; relays: { piece: Tx; onward: Tx[] }[]; collector: string | null } | null = null;
      let coveredUntil = -1;
      pieces.forEach((first, start) => {
        if (first.at <= coveredUntil || this.searchTruncated) return;
        const batch = pieces.slice(start).filter((t) => t.at - first.at <= SPLIT_WINDOW_MS);
        const relays = batch.flatMap((piece) => {
          const onward = relayOf(piece);
          return onward ? [{ piece, onward }] : [];
        });
        const relayAccounts = distinct(relays.map((r) => r.piece.to));
        if (this.overBudget(batch.length + relays.reduce((n, r) => n + r.onward.length, 0))) return;
        if (relayAccounts.length < SPLIT_RELAYS) return;
        // Nhân viên nhận lương cũng có vài người chuyển đi ngay: phải hội tụ về một nơi hoặc gần như tất cả cùng chuyển tiếp.
        const converging = new Map<string, Set<string>>();
        for (const { piece, onward } of relays) {
          for (const t of onward) converging.set(t.to, (converging.get(t.to) ?? new Set()).add(piece.to));
        }
        const collector = [...converging].filter(([, from]) => from.size >= SPLIT_RELAYS).sort((a, b) => b[1].size - a[1].size)[0]?.[0] ?? null;
        if (collector === null && relayAccounts.length < distinct(batch.map((t) => t.to)).length * PASS_THROUGH_RATIO) return;
        if (!best || relays.length > best.relays.length) best = { batch, relays, collector };
        coveredUntil = batch[batch.length - 1].at;
      });
      if (!best) continue;
      const { relays, collector } = best as { relays: { piece: Tx; onward: Tx[] }[]; collector: string | null };
      const pieceTxs = relays.map((r) => r.piece);
      const onward = [...new Set(relays.flatMap((r) => r.onward))];
      const relayAccounts = distinct(pieceTxs.map((t) => t.to));
      this.findings.push({
        pattern: "SMURFING_SPLIT",
        severity: "HIGH",
        totalVnd: sum(pieceTxs),
        transactionIds: [...pieceTxs, ...onward].map((t) => t.id),
        path: [[source], relayAccounts, collector ? [collector] : distinct(onward.map((t) => t.to))],
        suspects: collector && collector !== source ? [...relayAccounts, collector] : relayAccounts,
        explanation:
          `${this.label(source)} tách ${vnd(sum(pieceTxs))} thành ${pieceTxs.length} lệnh từ 6 đến dưới 10 triệu qua ${relayAccounts.length} tài khoản trung gian` +
          (collector ? `, rồi gom về ${this.label(collector)}.` : ", các tài khoản này đều chuyển tiếp ngay trong 60 phút."),
      });
    }
  }

  /** DFS theo thứ tự thời gian: mỗi chặng phải diễn ra sau chặng trước, giữ lại ít nhất 70% giá trị. */
  detectCycles(): void {
    const seen = new Set<string>();
    const visit = (path: Tx[], min: number, max: number): void => {
      const start = path[0];
      const last = path[path.length - 1];
      for (const next of this.outgoing.get(last.to) ?? []) {
        if (this.overBudget(1)) return;
        if (next.at < last.at) continue;
        if (next.at - start.at > CYCLE_WINDOW_MS) return;
        const low = Math.min(min, next.amount);
        const high = Math.max(max, next.amount);
        if (low < high * CYCLE_CONSERVATION) continue;
        if (next.to === start.from) {
          // Vòng 2 chặng A -> B -> A là trả nợ hoặc hoàn tiền.
          if (path.length >= 2) this.addCycle([...path, next], seen);
        } else if (path.length < CYCLE_MAX_LENGTH - 1 && !path.some((t) => t.from === next.to || t.to === next.to)) {
          visit([...path, next], low, high);
        }
      }
    };
    for (const start of this.txs) {
      if (start.amount >= MIN_LAYERING_VND * CYCLE_CONSERVATION) visit([start], start.amount, start.amount);
      if (this.searchTruncated) return;
    }
  }

  private addCycle(cycle: Tx[], seen: Set<string>): void {
    const accounts = cycle.map((t) => t.from);
    // Cùng một vòng lặp lại nhiều lần chỉ báo một lần; xoay về tài khoản nhỏ nhất để so sánh.
    const pivot = accounts.indexOf([...accounts].sort()[0]);
    const key = [...accounts.slice(pivot), ...accounts.slice(0, pivot)].join(">");
    const smallest = Math.min(...cycle.map((t) => t.amount));
    if (smallest < MIN_LAYERING_VND || seen.has(key)) return;
    seen.add(key);
    const duration = cycle[cycle.length - 1].at - cycle[0].at;
    this.findings.push({
      pattern: "CIRCULAR_WASH",
      severity: duration <= CYCLE_FAST_MS ? "HIGH" : "MEDIUM",
      totalVnd: smallest,
      transactionIds: cycle.map((t) => t.id),
      path: [...accounts, accounts[0]].map((account) => [account]),
      suspects: accounts,
      explanation: `${vnd(smallest)} đi một vòng qua ${accounts.length} tài khoản rồi quay về ${this.label(accounts[0])} trong ${Math.ceil(duration / MINUTE)} phút.`,
    });
  }
}

export function analyzeLedger(req: { transactions: LedgerTransaction[] }): FlowAnalysisResponse {
  const txs = parseLedger(req.transactions);
  const accounts = distinct(txs.flatMap((t) => [t.from, t.to]));
  const identity = new Map(accounts.map((account) => [account, lookupIndicator({ value: account, kind: "BANK_ACCOUNT" })]));
  const label = (account: string) => identity.get(account)!.maskedValue;

  const graph = new FlowGraph(txs, label);
  graph.detectFanIn();
  graph.detectPassThrough();
  graph.detectSmurfingSplit();
  graph.detectCycles();

  const flagged = (severity: FlowFinding["severity"], exclude: ReadonlySet<string> = new Set()) => {
    const patterns = new Map<string, Set<FlowPattern>>();
    for (const finding of graph.findings) {
      if (finding.severity !== severity) continue;
      for (const account of finding.suspects) {
        if (!exclude.has(account)) patterns.set(account, (patterns.get(account) ?? new Set()).add(finding.pattern));
      }
    }
    return patterns;
  };
  const describe = (patterns: Map<string, Set<FlowPattern>>): FlaggedAccount[] =>
    [...patterns].map(([account, found]) => ({
      accountMasked: label(account),
      accountHash: identity.get(account)!.indicatorHash,
      patterns: [...found],
    }));
  const freeze = flagged("HIGH");

  const findings = graph.findings.sort((a, b) => Number(b.severity === "HIGH") - Number(a.severity === "HIGH") || b.totalVnd - a.totalVnd);
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  // Nhiều dấu hiệu nhẹ (vài nhân viên trả tiền nhà ngay khi nhận lương) không được cộng dồn thành lệnh giữ tiền.
  const riskScore = highCount > 0 ? Math.min(100, 60 + 10 * highCount) : findings.length > 0 ? 40 : 0;
  return {
    verdict: verdictFromScore(riskScore),
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    transactionCount: txs.length,
    accountCount: accounts.length,
    findings: findings.slice(0, MAX_FINDINGS).map(({ path, suspects: _suspects, ...finding }) => ({
      ...finding,
      moneyPath: path.map((tier) => tier.map(label).join(" + ")),
    })),
    freezeCandidates: describe(freeze),
    reviewAccounts: describe(flagged("MEDIUM", new Set(freeze.keys()))),
    observations: graph.observations,
    searchTruncated: graph.searchTruncated,
  };
}
