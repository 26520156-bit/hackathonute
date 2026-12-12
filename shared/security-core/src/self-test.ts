/** Chạy: npm --workspace=@hackathon/security-core run test */
import assert from "node:assert/strict";
import { MUST_ALLOW, MUST_BLOCK, MUST_BLOCK_CRITICAL, REPORTED_ATTACK } from "./prompt-guard-cases";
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
