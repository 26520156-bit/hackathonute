import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256HexSync, sharedMap, sharedValue } from "@hackathon/security-core";
import { TRACK_METADATA, type AcademyTrackId } from "./curriculum-corpus";

const DEFAULT_WAL_PATH = join(fileURLToPath(new URL("..", import.meta.url)), ".cache", "academy-wal.jsonl");

export interface CertificatePayload {
  certId: string;
  learnerName: string;
  department: string;
  track: AcademyTrackId;
  trackTitle: string;
  standardRef: string;
  scorePercent: number;
  completedScenarios: number;
  issuedAt: string;
  issuer: string;
}

export interface IssuedCertificateRecord {
  payload: CertificatePayload;
  payloadSha256: string;
  signatureBase64Url: string;
  algorithm: "Ed25519";
  publicKeyFingerprintSha256: string;
}

type NotaryWalLine =
  | { kind: "ED25519_KEYS"; publicPem: string; privatePem: string; createdAt: string }
  | { kind: "CERTIFICATE"; data: IssuedCertificateRecord };

export class CertificateNotary {
  private readonly walPath: string;
  private publicKey!: KeyObject;
  private privateKey!: KeyObject;
  private publicPem = "";
  private publicKeyFingerprintSha256 = "";
  private readonly certs = sharedMap<IssuedCertificateRecord>("academy.certs");

  constructor(walPath?: string) {
    this.walPath = walPath || process.env.ACADEMY_WAL_PATH || DEFAULT_WAL_PATH;
    this.loadOrInitFromWal();
    // Chứng chỉ ký ở máy này phải xác minh được ở máy khác.
    sharedValue(
      "academy.keys",
      () => this.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      (pem) => {
        this.privateKey = createPrivateKey(pem);
        this.publicKey = createPublicKey(pem);
        this.publicPem = this.publicKey.export({ type: "spki", format: "pem" }).toString();
        this.publicKeyFingerprintSha256 = sha256HexSync(this.publicPem);
      },
    );
  }

  private appendWal(rec: NotaryWalLine): void {
    try {
      mkdirSync(dirname(this.walPath), { recursive: true });
      appendFileSync(this.walPath, `${JSON.stringify(rec)}\n`, "utf8");
    } catch {
      // non-fatal under restricted fs
    }
  }

  private loadOrInitFromWal(): void {
    let loadedKeys = false;
    if (existsSync(this.walPath)) {
      try {
        const lines = readFileSync(this.walPath, "utf8")
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        for (const line of lines) {
          const parsed = JSON.parse(line) as { kind?: string; publicPem?: string; privatePem?: string; data?: IssuedCertificateRecord };
          if (parsed.kind === "ED25519_KEYS" && parsed.publicPem && parsed.privatePem) {
            this.publicPem = parsed.publicPem;
            this.publicKey = createPublicKey(parsed.publicPem);
            this.privateKey = createPrivateKey(parsed.privatePem);
            this.publicKeyFingerprintSha256 = sha256HexSync(parsed.publicPem);
            loadedKeys = true;
          } else if (parsed.kind === "CERTIFICATE" && parsed.data?.payload?.certId) {
            this.certs.set(parsed.data.payload.certId, parsed.data);
          }
        }
      } catch {
        // tolerate truncated trailing line
      }
    }

    if (!loadedKeys) {
      const pair = generateKeyPairSync("ed25519");
      this.publicKey = pair.publicKey;
      this.privateKey = pair.privateKey;
      this.publicPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
      const privatePem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      this.publicKeyFingerprintSha256 = sha256HexSync(this.publicPem);
      this.appendWal({
        kind: "ED25519_KEYS",
        publicPem: this.publicPem,
        privatePem,
        createdAt: new Date().toISOString(),
      });
    }
  }

  public issueCertificate(params: {
    learnerName: string;
    department: string;
    track: AcademyTrackId;
    scorePercent: number;
    completedScenarios: number;
  }): {
    ok: boolean;
    statusCode: number;
    message: string;
    certificate?: IssuedCertificateRecord;
  } {
    const rawScore = Number(params.scorePercent);
    if (!Number.isFinite(rawScore) || rawScore < 0 || rawScore > 100) {
      return {
        ok: false,
        statusCode: 400,
        message: "Điểm số (scorePercent) phải nằm trong khoảng hợp lệ từ 0 đến 100%.",
      };
    }
    const score = Math.round(rawScore);
    if (score < 80) {
      return {
        ok: false,
        statusCode: 400,
        message: `Cần đạt tối thiểu 80% để cấp Chứng chỉ số Ed25519 (điểm hiện tại: ${score}%).`,
      };
    }

    const meta = TRACK_METADATA[params.track];
    const certId = `CERT-VN-2026-${randomBytes(3).toString("hex").toUpperCase()}`;
    const safeLearner = String(params.learnerName ?? "").trim().slice(0, 80) || "Học viên TrustShield";
    const safeDept = String(params.department ?? "").trim().slice(0, 60) || "Cộng đồng";
    const payload: CertificatePayload = {
      certId,
      learnerName: safeLearner,
      department: safeDept,
      track: params.track,
      trackTitle: meta.title,
      standardRef: meta.standard,
      scorePercent: Math.min(100, score),
      completedScenarios: Math.max(1, Math.min(60, Math.round(Number(params.completedScenarios || 1)))),
      issuedAt: new Date().toISOString(),
      issuer: "TrustShield Academy Vietnam · Hackathon 2026",
    };

    const canonical = canonicalJson(payload);
    const payloadSha256 = sha256HexSync(canonical);
    const sigBuf = sign(null, Buffer.from(canonical, "utf8"), this.privateKey);
    const signatureBase64Url = sigBuf.toString("base64url");

    const record: IssuedCertificateRecord = {
      payload,
      payloadSha256,
      signatureBase64Url,
      algorithm: "Ed25519",
      publicKeyFingerprintSha256: this.publicKeyFingerprintSha256,
    };

    this.certs.set(certId, record);
    this.appendWal({ kind: "CERTIFICATE", data: record });

    return {
      ok: true,
      statusCode: 201,
      message: `Đã cấp Chứng chỉ số Ed25519 ${certId} cho ${payload.learnerName}.`,
      certificate: record,
    };
  }

  public verifyCertificate(
    certId: string,
    overrides?: { payloadOverride?: CertificatePayload; signatureOverride?: string },
  ): {
    found: boolean;
    valid: boolean;
    reason: string;
    certificate?: IssuedCertificateRecord;
    publicKeyPem: string;
    publicKeyFingerprintSha256: string;
  } {
    const rec = this.certs.get(certId.trim().toUpperCase());
    if (!rec) {
      return {
        found: false,
        valid: false,
        reason: `Không tìm thấy mã chứng chỉ '${certId}' trong sổ công chứng TrustShield.`,
        publicKeyPem: this.publicPem,
        publicKeyFingerprintSha256: this.publicKeyFingerprintSha256,
      };
    }

    const hasValidOverrideObj =
      overrides?.payloadOverride !== undefined &&
      overrides.payloadOverride !== null &&
      typeof overrides.payloadOverride === "object" &&
      !Array.isArray(overrides.payloadOverride);
    const payloadToCheck = hasValidOverrideObj ? overrides!.payloadOverride! : rec.payload;
    if (overrides?.payloadOverride !== undefined && !hasValidOverrideObj) {
      return {
        found: true,
        valid: false,
        reason: "Payload kiểm định không hợp lệ (không phải đối tượng JSON chứng chỉ).",
        certificate: rec,
        publicKeyPem: this.publicPem,
        publicKeyFingerprintSha256: this.publicKeyFingerprintSha256,
      };
    }
    const sigToCheck = overrides?.signatureOverride ?? rec.signatureBase64Url;
    const canonical = canonicalJson(payloadToCheck);
    const computedHash = sha256HexSync(canonical);

    if (computedHash !== rec.payloadSha256) {
      return {
        found: true,
        valid: false,
        reason: "Phát hiện nội dung chứng chỉ bị chỉnh sửa (SHA-256 không khớp bản gốc đã ký).",
        certificate: rec,
        publicKeyPem: this.publicPem,
        publicKeyFingerprintSha256: this.publicKeyFingerprintSha256,
      };
    }

    let sigValid = false;
    try {
      const sigBuf = Buffer.from(sigToCheck, "base64url");
      sigValid = verify(null, Buffer.from(canonical, "utf8"), this.publicKey, sigBuf);
    } catch {
      sigValid = false;
    }

    return {
      found: true,
      valid: sigValid,
      reason: sigValid
        ? "Chữ ký mật mã Ed25519 và mã băm SHA-256 hợp lệ 100% — Chứng chỉ nguyên vẹn chưa từng bị sửa đổi."
        : "Chữ ký số Ed25519 không hợp lệ (đã bị sửa đổi hoặc giả mạo).",
      certificate: rec,
      publicKeyPem: this.publicPem,
      publicKeyFingerprintSha256: this.publicKeyFingerprintSha256,
    };
  }

  public getCertificate(certId: string): IssuedCertificateRecord | undefined {
    return this.certs.get(certId.trim().toUpperCase());
  }

  public listCertificates(limit = 30): IssuedCertificateRecord[] {
    return Array.from(this.certs.values())
      .sort((a, b) => b.payload.issuedAt.localeCompare(a.payload.issuedAt))
      .slice(0, limit);
  }

  public getPublicKeyInfo(): { publicKeyPem: string; fingerprintSha256: string; issuedCount: number } {
    return {
      publicKeyPem: this.publicPem,
      fingerprintSha256: this.publicKeyFingerprintSha256,
      issuedCount: this.certs.size,
    };
  }

  public renderCertificateCardHtml(cert: IssuedCertificateRecord): string {
    const p = cert.payload;
    const esc = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const issuedDate = new Date(p.issuedAt).toLocaleDateString("vi-VN", {
      year: "numeric",
      month: "long",
      day: "numeric",
    });

    return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Chứng Chỉ Số Ed25519 — ${esc(p.certId)}</title>
  <style>
    body { margin: 0; padding: 28px; background: #f6f7f9; color: #111827; font-family: "Be Vietnam Pro", "Segoe UI", system-ui, sans-serif; }
    .sheet {
      max-width: 820px; margin: 0 auto; background: #ffffff; border: 2px solid #1e4f8f;
      border-radius: 14px; padding: 36px 40px; position: relative;
    }
    .inner { border: 1px solid #d1d5db; border-radius: 10px; padding: 28px 32px; }
    .top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e5e7eb; padding-bottom: 16px; margin-bottom: 22px; }
    .org { font-weight: 700; color: #1e4f8f; font-size: 15px; }
    .badge { padding: 5px 12px; border-radius: 6px; background: #ecfdf5; border: 1px solid #a7f3d0; color: #047857; font-size: 12.5px; font-weight: 700; }
    h1 { margin: 0; font-size: 28px; letter-spacing: -0.01em; color: #111827; }
    .sub { color: #4b5563; font-size: 14.5px; margin-top: 4px; }
    .learner { margin: 22px 0 8px; font-size: 30px; font-weight: 700; color: #1e4f8f; }
    .dept { color: #4b5563; font-size: 15px; margin-bottom: 18px; }
    .meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 20px 0; }
    .m-box { background: #fafaf8; border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px; }
    .m-box span { display: block; font-size: 12px; color: #6b7280; }
    .m-box strong { display: block; font-size: 15px; margin-top: 4px; }
    .crypto { background: #f6f7f9; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; word-break: break-all; color: #374151; }
    .actions { max-width: 820px; margin: 16px auto 0; display: flex; gap: 10px; justify-content: flex-end; }
    .btn { background: #1e4f8f; color: #fff; border: none; border-radius: 8px; padding: 10px 18px; font-size: 14px; font-weight: 600; cursor: pointer; text-decoration: none; }
    .btn-soft { background: #fff; color: #111827; border: 1px solid #d1d5db; }
    @media print { body { background: #fff; padding: 0; } .actions { display: none; } }
  </style>
</head>
<body>
  <div class="sheet">
    <div class="inner">
      <div class="top">
        <div class="org">TRUSTSHIELD ACADEMY VIETNAM · HACKATHON 2026</div>
        <div class="badge">Xác thực chữ ký số Ed25519</div>
      </div>
      <h1>Chứng Chỉ Hoàn Thành Diễn Tập An Ninh Mạng &amp; AI</h1>
      <div class="sub">Tuân thủ ${esc(p.standardRef)}</div>
      <div class="learner">${esc(p.learnerName)}</div>
      <div class="dept">Đơn vị / Phòng ban: <strong>${esc(p.department)}</strong> · Lộ trình: <strong>${esc(p.trackTitle)}</strong></div>
      <div class="meta">
        <div class="m-box"><span>Mã chứng chỉ công khai</span><strong>${esc(p.certId)}</strong></div>
        <div class="m-box"><span>Điểm Miễn Dịch đạt được</span><strong>${p.scorePercent}% (${p.completedScenarios} kịch bản)</strong></div>
        <div class="m-box"><span>Ngày cấp</span><strong>${esc(issuedDate)}</strong></div>
      </div>
      <div class="crypto">
        <div><strong>Algorithm:</strong> Ed25519 (RFC 8032)</div>
        <div><strong>Payload SHA-256:</strong> ${esc(cert.payloadSha256)}</div>
        <div><strong>Ed25519 Signature:</strong> ${esc(cert.signatureBase64Url)}</div>
        <div><strong>Issuer Public Key SHA-256:</strong> ${esc(cert.publicKeyFingerprintSha256)}</div>
      </div>
    </div>
  </div>
  <div class="actions">
    <a class="btn btn-soft" href="/">Quay lại Học viện</a>
    <button class="btn" onclick="window.print()">In / Lưu PDF Chứng Chỉ</button>
  </div>
</body>
</html>`;
  }
}

export const certificateNotary = new CertificateNotary();
