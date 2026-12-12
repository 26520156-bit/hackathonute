// Tệp sinh tự động từ shared/security-core/src/pii-detector.ts. Đừng sửa tay.
// Dựng lại: npm --workspace=@hackathon/screen-guardian run build:detector
var PiiDetector = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);
  var stdin_exports = {};
  __export(stdin_exports, {
    SENSITIVE_LABEL_VI: () => SENSITIVE_LABEL_VI,
    detectSensitive: () => detectSensitive,
    maskSensitive: () => maskSensitive,
    passesLuhn: () => passesLuhn
  });
  const SENSITIVE_LABEL_VI = {
    CCCD: "Số căn cước (CCCD)",
    CMND: "Số chứng minh nhân dân",
    PASSPORT: "Số hộ chiếu",
    PHONE: "Số điện thoại",
    CARD_NUMBER: "Số thẻ ngân hàng",
    CVV: "Mã bảo mật thẻ (CVV)",
    OTP: "Mã OTP",
    PASSWORD: "Mật khẩu",
    BANK_ACCOUNT: "Số tài khoản ngân hàng",
    EMAIL: "Email",
    ADDRESS: "Địa chỉ nhà"
  };
  const fold = (text) => text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[đĐ]/g, "d").toLowerCase();
  function passesLuhn(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let n = Number(digits[digits.length - 1 - i]);
      if (i % 2 === 1) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
    }
    return digits.length >= 12 && sum % 10 === 0;
  }
  const onlyDigits = (text) => text.replace(/\D/g, "");
  const middle = (digits, head, tail) => `${digits.slice(0, head)}***${digits.slice(-tail)}`;
  const CONTEXT = {
    id: /\b(?:cmnd|cmtnd|cmt|chung minh|can cuoc|cccd|giay to|id ?card|national ?id|citizen)\b/,
    passport: /\b(?:passport|ho ?chieu)\b/,
    cvv: /\b(?:cvv2?|cvc2?|ma bao mat the)\b/,
    otp: /\b(?:otp|smart ?otp|ma xac (?:thuc|nhan|minh)|verification ?code|one[- ]?time|2fa)\b/,
    password: /\b(?:password|passwd|passcode|mat ?khau|ma pin|pin code)\b/,
    account: /\b(?:stk|so tai khoan|so tk|tai khoan ngan hang|bank ?account|account ?(?:no|number))\b/
  };
  const ADDRESS_RE = /\b(?:so (?:nha )?)?\d{1,4}[a-z]?(?:\/\d{1,4}[a-z]?)* ?,? (?:duong|pho|ngo|hem|ngach|kiet|thon|ap|to) [a-z0-9 ,./-]{2,60}\b(?:phuong|xa|quan|huyen|thi tran|thi xa|thanh pho|tp|tinh)\b/;
  function detectSensitive(text, context = "", passwordField = false) {
    const source = String(text ?? "").slice(0, 4e3).normalize("NFKC").replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, "");
    const hits = /* @__PURE__ */ new Map();
    const add = (kind, masked) => hits.set(`${kind}:${masked}`, { kind, masked });
    if (passwordField) return source.length >= 4 ? [{ kind: "PASSWORD", masked: "••••••" }] : [];
    const around = fold(`${context} ${source}`);
    const says = (name) => CONTEXT[name].test(around);
    let rest = source;
    const take = (pattern, accept, hit) => {
      rest = rest.replace(pattern, (raw) => {
        const digits = onlyDigits(raw);
        if (!accept(raw, digits)) return raw;
        add(...hit(raw, digits));
        return " ".repeat(raw.length);
      });
    };
    take(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, () => true, (raw) => ["EMAIL", `${raw.slice(0, 2)}***${raw.slice(raw.indexOf("@"))}`]);
    take(/(?<![\dA-Za-z])\d{4}(?:[ .-]?\d{4}){3}(?![\d])/g, (_r, d) => passesLuhn(d), (_r, d) => ["CARD_NUMBER", middle(d, 4, 4)]);
    take(/(?<![\dA-Za-z])0\d{2}(?:[ .-]?\d{3}){3}(?!\d)/g, (_r, d) => Number(d.slice(0, 3)) >= 1 && Number(d.slice(0, 3)) <= 96, (_r, d) => ["CCCD", middle(d, 3, 4)]);
    take(/(?<![\dA-Za-z])(?:\+?84[ .-]?|0)[35789]\d(?:[ .-]?\d){7}(?!\d)/g, () => true, (_r, d) => {
      const local = d.startsWith("84") ? `0${d.slice(2)}` : d;
      return ["PHONE", middle(local, 3, 3)];
    });
    take(/(?<![A-Za-z0-9])[BCEKNP]\d{7}(?![A-Za-z0-9])/g, () => true, (raw) => ["PASSPORT", `${raw.slice(0, 2)}***${raw.slice(-3)}`]);
    if (says("passport")) take(/(?<![A-Za-z0-9])[A-Z]{1,2}\d{7,8}(?![A-Za-z0-9])/gi, () => true, (raw) => ["PASSPORT", `${raw.slice(0, 2)}***${raw.slice(-3)}`]);
    if (says("id")) take(/(?<![\dA-Za-z])\d{9}(?!\d)/g, () => true, (_r, d) => ["CMND", middle(d, 3, 3)]);
    if (says("account")) take(/(?<![\dA-Za-z])\d(?:[ .-]?\d){7,18}(?!\d)/g, (raw) => !/^\d{1,3}(?:\.\d{3})+$/.test(raw), (_r, d) => ["BANK_ACCOUNT", middle(d, 2, 3)]);
    if (says("cvv")) take(/(?<![\dA-Za-z])\d{3,4}(?!\d)/g, () => true, () => ["CVV", "***"]);
    if (says("otp")) take(/(?<![\dA-Za-z.,])\d{4,8}(?![\d.,])/g, () => true, () => ["OTP", "******"]);
    if (says("password")) {
      const inline = /(?:password|passwd|passcode|mật ?khẩu|mat ?khau|mã pin|ma pin|pin code)\s*(?:là|la|is|:|=)\s*(\S{4,64})/i.exec(source);
      const fieldOnly = CONTEXT.password.test(fold(context)) && /^\S{4,64}$/.test(source.trim());
      if (inline || fieldOnly) add("PASSWORD", "••••••");
    }
    if (ADDRESS_RE.test(fold(source))) add("ADDRESS", "(địa chỉ nhà)");
    return [...hits.values()];
  }
  function maskSensitive(text, context = "") {
    let out = String(text ?? "").normalize("NFKC");
    const ctx = fold(`${context} ${out}`);
    const digitsMask = (head, tail) => (raw) => middle(onlyDigits(raw), head, tail);
    out = out.replace(/(?<![\dA-Za-z])\d{4}(?:[ .-]?\d{4}){3}(?!\d)/g, digitsMask(4, 4)).replace(/(?<![\dA-Za-z])0\d{2}(?:[ .-]?\d{3}){3}(?!\d)/g, digitsMask(3, 4)).replace(/(?<![\dA-Za-z])(?:\+?84[ .-]?|0)[35789]\d(?:[ .-]?\d){7}(?!\d)/g, digitsMask(3, 3)).replace(/(?<![A-Za-z0-9])[BCEKNP]\d{7}(?![A-Za-z0-9])/g, (raw) => `${raw.slice(0, 2)}***${raw.slice(-3)}`);
    if (CONTEXT.passport.test(ctx)) out = out.replace(/(?<![A-Za-z0-9])[A-Z]{1,2}\d{7,8}(?![A-Za-z0-9])/gi, (raw) => `${raw.slice(0, 2)}***${raw.slice(-3)}`);
    if (CONTEXT.id.test(ctx)) out = out.replace(/(?<![\dA-Za-z])\d{9}(?!\d)/g, digitsMask(3, 3));
    if (CONTEXT.cvv.test(ctx) || CONTEXT.otp.test(ctx)) out = out.replace(/(?<![\dA-Za-z.,*])\d{3,8}(?![\d.,*])/g, "******");
    return out.replace(/((?:password|passwd|passcode|mật ?khẩu|mat ?khau|mã pin|ma pin)\s*(?:là|la|is|:|=)\s*)\S{4,64}/gi, "$1••••••");
  }
  return __toCommonJS(stdin_exports);
})();
