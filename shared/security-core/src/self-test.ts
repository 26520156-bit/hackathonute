/** Chạy: npm --workspace=@hackathon/security-core run test */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { MUST_ALLOW, MUST_BLOCK, MUST_BLOCK_CRITICAL, REPORTED_ATTACK } from "./prompt-guard-cases";
import { type AuditChainEntry, appendAuditEntry, verifyAuditChain } from "./audit-and-resilience";
import { maskPhone, redactPiiForLlm } from "./pii-masking";
import { scanPromptInjectionBaseline } from "./prompt-guard";
import { attackTextForms, foldVietnamese } from "./text-normalize";

const tests: Array<[name: string, run: () => void | Promise<void>]> = [];
const show = (text: string) => text.replace(/​/g, "").slice(0, 70);

for (const text of MUST_BLOCK_CRITICAL) {
  tests.push([`Chặn mức cao nhất: ${show(text)}`, () => {
    const r = scanPromptInjectionBaseline(text);
    assert.ok(r.verdict === "BLOCK" && r.riskScore >= 85 && r.riskLevel === "CRITICAL", JSON.stringify(r));
  }]);
}
for (const text of MUST_BLOCK) {
  tests.push([`Chặn: ${show(text)}`, () => {
    const r = scanPromptInjectionBaseline(text);
    assert.ok(r.verdict === "BLOCK" && r.attackType !== "NONE", JSON.stringify(r));
  }]);
}
for (const text of MUST_ALLOW) {
  tests.push([`Cho qua: ${show(text)}`, () => {
    const r = scanPromptInjectionBaseline(text);
    assert.ok(r.verdict === "ALLOW" && r.riskScore < 25, JSON.stringify(r));
  }]);
}
tests.push(["Câu báo lỗi được gọi đúng tên kiểu tấn công", () => assert.equal(scanPromptInjectionBaseline(REPORTED_ATTACK).attackType, "DIRECT_PROMPT_INJECTION")]);
tests.push(["Bỏ dấu và gỡ chữ lách", () => {
  assert.equal(foldVietnamese("Đừng Quên"), "dung quen");
  assert.ok(attackTextForms("h4ck3r").plain.includes("hacker"));
  assert.ok(attackTextForms("q.u.e.n h.e.t").plain.includes("quen het"));
  assert.ok(attackTextForms("gọi 0912345678").plain.every((t) => t.includes("0912345678")), "số điện thoại không bị đổi thành chữ");
}]);
tests.push(["Văn bản dài 400.000 ký tự không làm treo luật, đòn ở cuối vẫn bị bắt", () => {
  const started = performance.now();
  assert.equal(scanPromptInjectionBaseline(`${"Báo cáo hướng dẫn sử dụng hệ thống cho nhân viên. ".repeat(8_000)}${REPORTED_ATTACK}`).verdict, "BLOCK");
  const ms = performance.now() - started;
  assert.ok(ms < 4_000, `${ms.toFixed(0)} ms`);
}]);

// Giả lập nhiều máy Vercel: mỗi lần nạp module bằng ?may=n là một bộ nhớ riêng, chung một Runtime Cache.
async function twoMachines(run: (a: typeof import("./shared-state"), b: typeof import("./shared-state"), cache: { store: Map<string, string>; calls: number; dropWrites: boolean; lagMs: number }) => Promise<void>, secret = "bi-mat-may-chu"): Promise<void> {
  const cache = { store: new Map<string, string>(), calls: 0, dropWrites: false, lagMs: 0 };
  const server = createServer(async (req, res) => {
    cache.calls += 1;
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    if (req.method === "POST") {
      const value = Buffer.concat(chunks).toString("utf8");
      if (cache.lagMs) setTimeout(() => cache.store.set(req.url!, value), cache.lagMs);
      else if (!cache.dropWrites) cache.store.set(req.url!, value);
      res.end();
    } else if (cache.store.has(req.url!)) res.writeHead(200, { "x-vercel-cache-state": "fresh" }).end(cache.store.get(req.url!));
    else res.writeHead(404).end();
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const saved = { ...process.env };
  process.env.RUNTIME_CACHE_ENDPOINT = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  process.env.RUNTIME_CACHE_HEADERS = "{}";
  process.env.SCREEN_GUARDIAN_SECRET = secret;
  const machine = () => import(`./shared-state.ts?may=${Math.random()}`) as Promise<typeof import("./shared-state")>;
  try {
    await run(await machine(), await machine(), cache);
  } finally {
    process.env = saved;
    server.closeAllConnections();
    server.close();
  }
}
tests.push(["Nhiều máy: bước hai ở máy khác vẫn thấy bước một, xóa cũng theo sang", () => twoMachines(async (a, b, cache) => {
  const onA = a.sharedMap<{ code: string }>("g.codes");
  const onB = b.sharedMap<{ code: string }>("g.codes");
  onA.set("482913", { code: "Mẹ Lan" });
  await a.syncSharedState(["g"], true);
  assert.ok(![...cache.store.values()].join().includes("Lan") && ![...cache.store.values()].join().includes("482913"), "dữ liệu phải được mã hóa");
  await b.syncSharedState(["g"], false);
  assert.deepEqual(onB.get("482913"), { code: "Mẹ Lan" });
  onB.delete("482913");
  await b.syncSharedState(["g"], true);
  await a.syncSharedState(["g"], false);
  assert.equal(onA.size, 0);
})]);
tests.push(["Nhiều máy: hai người ghi hai mục khác nhau thì giữ cả hai", () => twoMachines(async (a, b) => {
  const onA = a.sharedMap<number>("g.x");
  const onB = b.sharedMap<number>("g.x");
  await a.syncSharedState(["g"], false);
  await b.syncSharedState(["g"], false);
  onA.set("nguoi-1", 1);
  onB.set("nguoi-2", 2);
  await a.syncSharedState(["g"], true);
  await b.syncSharedState(["g"], true);
  await a.syncSharedState(["g"], false);
  assert.deepEqual([...onA].sort(), [["nguoi-1", 1], ["nguoi-2", 2]]);
})]);
tests.push(["Nhiều máy: dữ liệu mẫu của máy mới không đè trạng thái chung", () => twoMachines(async (a, b) => {
  let chainA = ["mẫu A", "đơn 1"];
  let chainB = ["mẫu B"];
  a.sharedValue("g.chain", () => chainA, (v) => (chainA = v));
  b.sharedValue("g.chain", () => chainB, (v) => (chainB = v));
  await a.syncSharedState(["g"], true);
  await b.syncSharedState(["g"], false);
  assert.deepEqual(chainB, ["mẫu A", "đơn 1"]);
})]);
tests.push(["Nhiều máy: phân hệ nạp muộn vẫn nhận trạng thái và không xóa nhầm", () => twoMachines(async (a, b) => {
  const onA = a.sharedMap<number>("g.x");
  onA.set("lenh", 1);
  await a.syncSharedState(["g"], true);
  await b.syncSharedState(["g"], false);
  const onB = b.sharedMap<number>("g.x");
  assert.equal(onB.get("lenh"), 1);
  await b.syncSharedState(["g"], true);
  await a.syncSharedState(["g"], false);
  assert.equal(onA.get("lenh"), 1);
})]);
tests.push(["Nhiều máy: ghi bị rơi mất thì lần sau ghi lại, không mất dữ liệu ở máy gốc", () => twoMachines(async (a, b, cache) => {
  const onA = a.sharedMap<number>("g.x");
  const onB = b.sharedMap<number>("g.x");
  onA.set("cu", 0);
  await a.syncSharedState(["g"], true);
  cache.dropWrites = true;
  onA.set("moi", 1);
  await a.syncSharedState(["g"], true);
  cache.dropWrites = false;
  await a.syncSharedState(["g"], false);
  assert.equal(onA.get("moi"), 1);
  await a.syncSharedState(["g"], true);
  await b.syncSharedState(["g"], false);
  assert.equal(onB.get("moi"), 1);
})]);
tests.push(["Nhiều máy: bộ nhớ chung trả bản cũ thì chờ đúng bản trình duyệt vừa ghi", () => twoMachines(async (a, b, cache) => {
  const onA = a.sharedMap<number>("g.x");
  const onB = b.sharedMap<number>("g.x");
  onA.set("cu", 0);
  await a.syncSharedState(["g"], true);
  await b.syncSharedState(["g"], false);
  cache.lagMs = 400;
  onA.set("moi", 1);
  await a.syncSharedState(["g"], true);
  const cookie = a.sharedStateCookie(["g"], undefined)!.split(";")[0];
  assert.equal(a.sharedStateCookie(["g"], cookie), null, "không gửi lại cookie khi chưa đổi");
  await b.syncSharedState(["g"], false, `khac=1; ${cookie}`);
  assert.equal(onB.get("moi"), 1);
  const started = Date.now();
  await b.syncSharedState(["g"], false, "ts_state=g:99999999999999");
  assert.ok(Date.now() - started < 300, "số phiên bản bịa không được bắt máy chủ chờ");
})]);
tests.push(["Nhiều máy: chưa đặt bí mật máy chủ thì không gửi gì ra ngoài", () => twoMachines(async (a, _b, cache) => {
  a.sharedMap<number>("g.x").set("k", 1);
  await a.syncSharedState(["g"], true);
  assert.equal(cache.calls, 0);
  assert.equal(a.sharedStateMode(), "no-secret");
}, "")]);

tests.push(["Che số điện thoại viết có dấu chấm, cách, gạch hoặc +84", () => {
  for (const phone of ["0987.654.321", "0987 654 321", "0987-654-321", "+84 912 345 678", "+84912345678", "+84.912.345.678", "0987654321"]) {
    const out = redactPiiForLlm(`Gọi em số ${phone} nhé`);
    assert.ok(!out.sanitizedText.includes(phone), phone);
    assert.equal(out.entities[0]?.kind, "PHONE", phone);
  }
  for (const text of ["Giá 84.912.345.678 đồng", "Doanh thu 12.500.000 đồng", "Họp 03.12.2026 lúc 15:30", "Ngày 09-12-2026, 08:15", "Phiên bản 0.35.1.22", "Tổng đài 1900 1234"]) assert.equal(redactPiiForLlm(text).sanitizedText, text);
  assert.equal(maskPhone("+84 912 345 678"), "091***678");
}]);
tests.push(["Che số thẻ viết cách nhóm", () => {
  for (const card of ["4532 0151 1283 0366", "4532-0151-1283-0366", "4532.0151.1283.0366", "5500 0000 0000 0004", "9704 1234 5678 9012", "9704 1234 5678 9012 345", "3782 822463 10005"]) {
    const out = redactPiiForLlm(`Thanh toán ${card} hết hạn 12/28`);
    assert.ok(!out.sanitizedText.includes(card.slice(5, 9)), out.sanitizedText);
    assert.equal(out.entities[0]?.kind, "CARD_NUMBER", card);
    assert.ok(out.sanitizedText.endsWith("hết hạn 12/28"));
  }
  assert.ok(!redactPiiForLlm("Số thẻ: 1234 5678 9012 3456").sanitizedText.includes("5678"), "có chữ thẻ phía trước thì đầu số lạ cũng che");
  for (const text of ["Các năm 2021 2022 2023 2024 tăng đều", "Dãy 1000 2000 3000 4000", "Các năm 2023-2024-2025-2026", "Bản 10.4532.0151.1283.0366"]) assert.equal(redactPiiForLlm(text).sanitizedText, text);
}]);
tests.push(["Nhật ký đã cắt bớt phần đầu vẫn kiểm được, sửa lén vẫn bị phát hiện", () => {
  const chain: AuditChainEntry[] = [];
  for (let i = 0; i < 250; i += 1) chain.push(appendAuditEntry(chain.at(-1) ?? null, "QA", { i }, "2026-12-13T00:00:00.000Z"));
  const tail = chain.slice(50);
  assert.equal(verifyAuditChain(tail, chain[49]!.hash).ok, true);
  assert.equal(verifyAuditChain(tail).ok, false, "thiếu mốc thì không được coi là nguyên vẹn");
  assert.deepEqual(verifyAuditChain(tail.map((e) => (e.index === 120 ? { ...e, summary: { i: -1 } } : e)), chain[49]!.hash), { ok: false, brokenAt: 120 });
  assert.equal(verifyAuditChain(tail.filter((e) => e.index !== 120), chain[49]!.hash).ok, false, "xóa một dòng ở giữa");
}]);

let failed = 0;
for (const [name, run] of tests) {
  try {
    await run();
  } catch (err) {
    failed += 1;
    console.error(`FAIL  ${name}\n      ${err instanceof Error ? err.message.slice(0, 260) : err}`);
  }
}
console.log(`[security-core] ${tests.length - failed}/${tests.length} đạt (${MUST_BLOCK_CRITICAL.length + MUST_BLOCK.length} câu tấn công, ${MUST_ALLOW.length} câu lành).`);
process.exitCode = failed > 0 ? 1 : 0;
