import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as edSign,
  verify as edVerify,
} from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256HexSync } from "@hackathon/security-core";

/**
 * MÁY 5 (KHA) — HIERARCHICAL ENVELOPE KMS (AES-256-GCM) & ED25519 PKI ATTESTATION MANAGER
 * Cài đặt 100% thuần `node:crypto` (0 dependency ngoài):
 *   1. Hierarchical Envelope Encryption: Root KEK (256-bit) bọc các Service DEK (AES-256-GCM) theo phiên bản v1 -> v2 -> v3.
 *      Keyring lưu xuống `.cache/kms-keyring.json` — TUYỆT ĐỐI KHÔNG lưu DEK hay Ed25519 Private Key ở dạng plaintext!
 *   2. Zero-Downtime Key Rotation & Re-Encryption: Xoay khóa v1 -> v2 -> v3 không gián đoạn; dữ liệu mới mã hóa bằng
 *      khóa ACTIVE mới nhất, dữ liệu cũ vẫn giải mã mượt bằng DECRYPT_ONLY; hỗ trợ reencrypt hàng loạt và REVOKE khóa cũ.
 *   3. Ed25519 Cryptographic Attestation Signer: Ký số bất đối xứng cho Release Certificate & 4 Hồ sơ Board Governance;
 *      xác minh offline bằng Public Key PEM (sửa dù chỉ 1 bit cũng báo giả mạo ngay!).
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CACHE_DIR = resolve(HERE, "../.cache");

export class KmsError extends Error {
  constructor(
    public readonly code: string,
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = "KmsError";
  }
}

export type KeyVersionStatus = "ACTIVE" | "DECRYPT_ONLY" | "REVOKED";

export interface StoredDekRecord {
  version: number;
  keyId: string;
  algorithm: "AES-256-GCM";
  status: KeyVersionStatus;
  createdAt: string;
  rotatedAt: string | null;
  revokedAt: string | null;
  reason: string;
  wrappedDekB64: string;
  wrapIvB64: string;
  wrapAuthTagB64: string;
}

export interface StoredEd25519Record {
  keyId: string;
  algorithm: "Ed25519";
  fingerprintSha256: string;
  createdAt: string;
  publicKeyPem: string;
  wrappedPrivateKeyPemB64: string;
  wrapIvB64: string;
  wrapAuthTagB64: string;
}

interface PersistedKeyring {
  schemaVersion: 1;
  kekFingerprintSha256: string;
  activeDekVersion: number;
  deks: StoredDekRecord[];
  ed25519: StoredEd25519Record;
  updatedAt: string;
}

export interface EnvelopeCiphertext {
  keyVersion: number;
  keyId: string;
  alg: "AES-256-GCM";
  ivB64: string;
  authTagB64: string;
  ciphertextB64: string;
  aad: string;
}

export interface SignedEd25519Certificate {
  certId: string;
  subject: string;
  algorithm: "Ed25519";
  keyId: string;
  keyFingerprint: string;
  issuedAt: string;
  payloadSha256: string;
  payload: Record<string, unknown>;
  signatureB64: string;
  publicKeyPem: string;
}

export interface CertificateVerificationResult {
  valid: boolean;
  certId: string;
  subject: string;
  keyFingerprint: string;
  payloadSha256Matches: boolean;
  signatureValid: boolean;
  reason: string;
}

export interface PublicKeyVersionInfo {
  version: number;
  keyId: string;
  algorithm: "AES-256-GCM";
  status: KeyVersionStatus;
  createdAt: string;
  rotatedAt: string | null;
  revokedAt: string | null;
  reason: string;
}

export interface KmsStatusSnapshot {
  keyringPath: string;
  kekFingerprintSha256: string;
  activeDekVersion: number;
  activeKeyId: string;
  totalKeyVersions: number;
  keyVersions: PublicKeyVersionInfo[];
  ed25519: {
    keyId: string;
    algorithm: "Ed25519";
    fingerprintSha256: string;
    createdAt: string;
    publicKeyPem: string;
  };
  updatedAt: string;
}

function resolveRootKek(explicitKek?: Buffer): Buffer {
  if (explicitKek) {
    if (explicitKek.length !== 32) {
      throw new KmsError("INVALID_KEK_LENGTH", 500, "Root KEK must be exactly 32 bytes (256-bit).");
    }
    return explicitKek;
  }
  const envHex = process.env.KMS_ROOT_KEK_HEX?.trim();
  if (envHex && /^[a-fA-F0-9]{64}$/.test(envHex)) {
    return Buffer.from(envHex, "hex");
  }
  // Deterministic local demo KEK derivation (only used when KMS_ROOT_KEK_HEX is unset in local hackathon mode)
  const seed = process.env.HUB_SECRET_TOKEN || "AI-DEFENSE-2026-LOCAL-DEMO-KEK-SEED";
  return createHash("sha256").update(`KMS-ROOT-KEK-V1::${seed}`).digest();
}

function wrapSecretWithKek(
  kek: Buffer,
  secretBytes: Buffer,
  aadLabel: string,
): { wrappedB64: string; ivB64: string; authTagB64: string } {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", kek, iv);
  cipher.setAAD(Buffer.from(aadLabel, "utf8"));
  const encrypted = Buffer.concat([cipher.update(secretBytes), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    wrappedB64: encrypted.toString("base64"),
    ivB64: iv.toString("base64"),
    authTagB64: authTag.toString("base64"),
  };
}

function unwrapSecretWithKek(
  kek: Buffer,
  wrappedB64: string,
  ivB64: string,
  authTagB64: string,
  aadLabel: string,
): Buffer {
  try {
    const decipher = createDecipheriv("aes-256-gcm", kek, Buffer.from(ivB64, "base64"));
    decipher.setAAD(Buffer.from(aadLabel, "utf8"));
    decipher.setAuthTag(Buffer.from(authTagB64, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(wrappedB64, "base64")), decipher.final()]);
  } catch {
    throw new KmsError("KEK_UNWRAP_FAILED", 500, `Failed to unwrap key material for '${aadLabel}'.`);
  }
}

export function verifyEd25519CertificateOffline(
  cert: SignedEd25519Certificate,
  trustedPublicKeyPem?: string,
): CertificateVerificationResult {
  if (!cert || typeof cert !== "object" || !cert.payload || typeof cert.signatureB64 !== "string") {
    return {
      valid: false,
      certId: String((cert as { certId?: unknown })?.certId ?? "UNKNOWN"),
      subject: String((cert as { subject?: unknown })?.subject ?? "UNKNOWN"),
      keyFingerprint: "",
      payloadSha256Matches: false,
      signatureValid: false,
      reason: "MALFORMED_CERTIFICATE_STRUCTURE",
    };
  }

  const pem = (trustedPublicKeyPem ?? cert.publicKeyPem ?? "").trim();
  if (!pem.includes("BEGIN PUBLIC KEY")) {
    return {
      valid: false,
      certId: cert.certId,
      subject: cert.subject,
      keyFingerprint: cert.keyFingerprint ?? "",
      payloadSha256Matches: false,
      signatureValid: false,
      reason: "MISSING_OR_INVALID_PUBLIC_KEY_PEM",
    };
  }

  const canonicalPayload = canonicalJson({
    certId: cert.certId,
    subject: cert.subject,
    keyId: cert.keyId,
    issuedAt: cert.issuedAt,
    payload: cert.payload,
  });
  const computedPayloadSha256 = sha256HexSync(canonicalJson(cert.payload));
  const payloadSha256Matches = computedPayloadSha256 === cert.payloadSha256;

  let signatureValid = false;
  try {
    const pubKeyObj = createPublicKey(pem);
    const sigBuf = Buffer.from(cert.signatureB64, "base64");
    signatureValid = edVerify(null, Buffer.from(canonicalPayload, "utf8"), pubKeyObj, sigBuf);
  } catch {
    signatureValid = false;
  }

  const valid = payloadSha256Matches && signatureValid;
  return {
    valid,
    certId: cert.certId,
    subject: cert.subject,
    keyFingerprint: createHash("sha256").update(pem).digest("hex").slice(0, 32),
    payloadSha256Matches,
    signatureValid,
    reason: valid
      ? "VERIFIED_ED25519_AUTHENTIC"
      : !payloadSha256Matches
        ? "PAYLOAD_DIGEST_TAMPERED"
        : "ED25519_SIGNATURE_INVALID_OR_TAMPERED",
  };
}

export class EnvelopeKmsPkiManager {
  private readonly cacheDir: string;
  private readonly keyringPath: string;
  private readonly rootKek: Buffer;
  private readonly kekFingerprintSha256: string;
  private keyring!: PersistedKeyring;

  constructor(options?: { cacheDir?: string; rootKek?: Buffer }) {
    this.cacheDir = options?.cacheDir ?? process.env.SOC_CACHE_DIR ?? DEFAULT_CACHE_DIR;
    mkdirSync(this.cacheDir, { recursive: true });
    this.keyringPath = resolve(this.cacheDir, "kms-keyring.json");
    this.rootKek = resolveRootKek(options?.rootKek);
    this.kekFingerprintSha256 = createHash("sha256").update(this.rootKek).digest("hex").slice(0, 32);
    this.loadOrInitializeKeyring();
  }

  public getKeyringPath(): string {
    return this.keyringPath;
  }

  private persistKeyring(): void {
    this.keyring.updatedAt = new Date().toISOString();
    const tmpPath = `${this.keyringPath}.${randomUUID().slice(0, 6)}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(this.keyring, null, 2), "utf8");
    renameSync(tmpPath, this.keyringPath);
  }

  private createDekRecord(version: number, reason: string): StoredDekRecord {
    const rawDek = randomBytes(32); // 256-bit AES-GCM DEK
    const keyId = `dek-v${version}`;
    const wrapped = wrapSecretWithKek(this.rootKek, rawDek, `kek-wrap:${keyId}`);
    return {
      version,
      keyId,
      algorithm: "AES-256-GCM",
      status: "ACTIVE",
      createdAt: new Date().toISOString(),
      rotatedAt: null,
      revokedAt: null,
      reason,
      wrappedDekB64: wrapped.wrappedB64,
      wrapIvB64: wrapped.ivB64,
      wrapAuthTagB64: wrapped.authTagB64,
    };
  }

  private createEd25519Record(): StoredEd25519Record {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const keyId = `ed25519-${randomUUID().slice(0, 8)}`;
    const wrappedPriv = wrapSecretWithKek(this.rootKek, Buffer.from(privateKeyPem, "utf8"), `kek-wrap:${keyId}`);
    const fingerprintSha256 = createHash("sha256").update(publicKeyPem.trim()).digest("hex").slice(0, 32);

    return {
      keyId,
      algorithm: "Ed25519",
      fingerprintSha256,
      createdAt: new Date().toISOString(),
      publicKeyPem,
      wrappedPrivateKeyPemB64: wrappedPriv.wrappedB64,
      wrapIvB64: wrappedPriv.ivB64,
      wrapAuthTagB64: wrappedPriv.authTagB64,
    };
  }

  private loadOrInitializeKeyring(): void {
    if (existsSync(this.keyringPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.keyringPath, "utf8")) as PersistedKeyring;
        if (
          parsed &&
          parsed.schemaVersion === 1 &&
          Array.isArray(parsed.deks) &&
          parsed.deks.length > 0 &&
          parsed.ed25519?.publicKeyPem &&
          parsed.kekFingerprintSha256 === this.kekFingerprintSha256
        ) {
          this.keyring = parsed;
          return;
        }
      } catch {
        // Corrupted keyring falls through to safe re-init
      }
    }

    const v1 = this.createDekRecord(1, "Initial primary AES-256-GCM DEK v1");
    const ed = this.createEd25519Record();
    this.keyring = {
      schemaVersion: 1,
      kekFingerprintSha256: this.kekFingerprintSha256,
      activeDekVersion: 1,
      deks: [v1],
      ed25519: ed,
      updatedAt: new Date().toISOString(),
    };
    this.persistKeyring();
  }

  private getUnwrappedDek(version: number): { record: StoredDekRecord; rawDek: Buffer } {
    const rec = this.keyring.deks.find((d) => d.version === version);
    if (!rec) {
      throw new KmsError("KEY_VERSION_NOT_FOUND", 404, `DEK version v${version} does not exist.`);
    }
    if (rec.status === "REVOKED") {
      throw new KmsError("KEY_REVOKED", 403, `DEK version v${version} has been REVOKED and cannot be used.`);
    }
    const rawDek = unwrapSecretWithKek(
      this.rootKek,
      rec.wrappedDekB64,
      rec.wrapIvB64,
      rec.wrapAuthTagB64,
      `kek-wrap:${rec.keyId}`,
    );
    return { record: rec, rawDek };
  }

  public getStatus(): KmsStatusSnapshot {
    const active = this.keyring.deks.find((d) => d.version === this.keyring.activeDekVersion);
    return {
      keyringPath: this.keyringPath,
      kekFingerprintSha256: this.keyring.kekFingerprintSha256,
      activeDekVersion: this.keyring.activeDekVersion,
      activeKeyId: active?.keyId ?? `dek-v${this.keyring.activeDekVersion}`,
      totalKeyVersions: this.keyring.deks.length,
      keyVersions: this.keyring.deks.map((d) => ({
        version: d.version,
        keyId: d.keyId,
        algorithm: d.algorithm,
        status: d.status,
        createdAt: d.createdAt,
        rotatedAt: d.rotatedAt,
        revokedAt: d.revokedAt,
        reason: d.reason,
      })),
      ed25519: {
        keyId: this.keyring.ed25519.keyId,
        algorithm: this.keyring.ed25519.algorithm,
        fingerprintSha256: this.keyring.ed25519.fingerprintSha256,
        createdAt: this.keyring.ed25519.createdAt,
        publicKeyPem: this.keyring.ed25519.publicKeyPem,
      },
      updatedAt: this.keyring.updatedAt,
    };
  }

  public rotateKey(reason = "Scheduled zero-downtime key rotation"): {
    previousVersion: number;
    newVersion: number;
    newKeyId: string;
    status: KmsStatusSnapshot;
  } {
    const previousVersion = this.keyring.activeDekVersion;
    const nowIso = new Date().toISOString();
    for (const d of this.keyring.deks) {
      if (d.status === "ACTIVE") {
        d.status = "DECRYPT_ONLY";
        d.rotatedAt = nowIso;
      }
    }
    const nextVersion = Math.max(...this.keyring.deks.map((d) => d.version)) + 1;
    const created = this.createDekRecord(nextVersion, reason.slice(0, 160));
    this.keyring.deks.push(created);
    this.keyring.activeDekVersion = nextVersion;
    this.persistKeyring();

    return {
      previousVersion,
      newVersion: nextVersion,
      newKeyId: created.keyId,
      status: this.getStatus(),
    };
  }

  public revokeKey(version: number, reason = "Cryptographic lifecycle revocation"): PublicKeyVersionInfo {
    const rec = this.keyring.deks.find((d) => d.version === version);
    if (!rec) {
      throw new KmsError("KEY_VERSION_NOT_FOUND", 404, `DEK version v${version} not found.`);
    }
    if (rec.status === "ACTIVE") {
      throw new KmsError(
        "CANNOT_REVOKE_ACTIVE_KEY",
        409,
        `Cannot revoke active DEK v${version}. Rotate to a newer version first to maintain zero downtime.`,
      );
    }
    rec.status = "REVOKED";
    rec.revokedAt = new Date().toISOString();
    rec.reason = reason.slice(0, 160);
    this.persistKeyring();

    return {
      version: rec.version,
      keyId: rec.keyId,
      algorithm: rec.algorithm,
      status: rec.status,
      createdAt: rec.createdAt,
      rotatedAt: rec.rotatedAt,
      revokedAt: rec.revokedAt,
      reason: rec.reason,
    };
  }

  public encrypt(plaintext: string, aad?: string): EnvelopeCiphertext {
    const { record, rawDek } = this.getUnwrappedDek(this.keyring.activeDekVersion);
    const iv = randomBytes(12);
    const effectiveAad = (aad?.trim() || `kms-envelope:${record.keyId}`).slice(0, 128);
    const cipher = createCipheriv("aes-256-gcm", rawDek, iv);
    cipher.setAAD(Buffer.from(effectiveAad, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      keyVersion: record.version,
      keyId: record.keyId,
      alg: "AES-256-GCM",
      ivB64: iv.toString("base64"),
      authTagB64: authTag.toString("base64"),
      ciphertextB64: ciphertext.toString("base64"),
      aad: effectiveAad,
    };
  }

  public decrypt(envelope: EnvelopeCiphertext): { plaintext: string; keyVersion: number; keyId: string } {
    if (
      !envelope ||
      typeof envelope !== "object" ||
      typeof envelope.keyVersion !== "number" ||
      typeof envelope.ivB64 !== "string" ||
      typeof envelope.authTagB64 !== "string" ||
      typeof envelope.ciphertextB64 !== "string"
    ) {
      throw new KmsError("INVALID_ENVELOPE", 400, "Malformed AES-256-GCM envelope ciphertext.");
    }

    const { record, rawDek } = this.getUnwrappedDek(envelope.keyVersion);
    const iv = Buffer.from(envelope.ivB64, "base64");
    const authTag = Buffer.from(envelope.authTagB64, "base64");
    const ciphertext = Buffer.from(envelope.ciphertextB64, "base64");
    if (iv.length !== 12 || authTag.length !== 16) {
      throw new KmsError("DECRYPTION_AUTH_FAILED", 400, "Invalid AES-256-GCM IV or 128-bit AuthTag length.");
    }

    try {
      const decipher = createDecipheriv("aes-256-gcm", rawDek, iv);
      const effectiveAad = typeof envelope.aad === "string" ? envelope.aad : `kms-envelope:${record.keyId}`;
      decipher.setAAD(Buffer.from(effectiveAad, "utf8"));
      decipher.setAuthTag(authTag);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return {
        plaintext: decrypted.toString("utf8"),
        keyVersion: record.version,
        keyId: record.keyId,
      };
    } catch {
      throw new KmsError(
        "DECRYPTION_AUTH_FAILED",
        400,
        "AES-256-GCM authentication failed: ciphertext, IV, AAD, or AuthTag has been tampered with.",
      );
    }
  }

  public reencrypt(envelope: EnvelopeCiphertext): {
    fromVersion: number;
    toVersion: number;
    envelope: EnvelopeCiphertext;
  } {
    const { plaintext, keyVersion } = this.decrypt(envelope);
    const updatedAad = envelope.aad?.startsWith("kms-envelope:dek-v")
      ? undefined
      : envelope.aad;
    const rewrapped = this.encrypt(plaintext, updatedAad);
    return {
      fromVersion: keyVersion,
      toVersion: rewrapped.keyVersion,
      envelope: rewrapped,
    };
  }

  public reencryptBatch(envelopes: EnvelopeCiphertext[]): {
    totalProcessed: number;
    reencryptedCount: number;
    targetVersion: number;
    envelopes: EnvelopeCiphertext[];
  } {
    const out: EnvelopeCiphertext[] = [];
    let reencryptedCount = 0;
    for (const env of envelopes) {
      if (env.keyVersion === this.keyring.activeDekVersion) {
        // Verify authenticity even if already on active version
        this.decrypt(env);
        out.push(env);
      } else {
        out.push(this.reencrypt(env).envelope);
        reencryptedCount += 1;
      }
    }
    return {
      totalProcessed: envelopes.length,
      reencryptedCount,
      targetVersion: this.keyring.activeDekVersion,
      envelopes: out,
    };
  }

  public signCertificate(payload: Record<string, unknown>, subject = "AI_DEFENSE_SECURITY_RELEASE_ATTESTATION"): SignedEd25519Certificate {
    const ed = this.keyring.ed25519;
    const privPemBuf = unwrapSecretWithKek(
      this.rootKek,
      ed.wrappedPrivateKeyPemB64,
      ed.wrapIvB64,
      ed.wrapAuthTagB64,
      `kek-wrap:${ed.keyId}`,
    );
    const privateKeyObj = createPrivateKey(privPemBuf.toString("utf8"));

    const certId = `ED25519-CERT-${randomUUID().slice(0, 8).toUpperCase()}`;
    const issuedAt = new Date().toISOString();
    const payloadSha256 = sha256HexSync(canonicalJson(payload));
    const canonicalToSign = canonicalJson({
      certId,
      subject,
      keyId: ed.keyId,
      issuedAt,
      payload,
    });
    const sigBuf = edSign(null, Buffer.from(canonicalToSign, "utf8"), privateKeyObj);

    return {
      certId,
      subject,
      algorithm: "Ed25519",
      keyId: ed.keyId,
      keyFingerprint: ed.fingerprintSha256,
      issuedAt,
      payloadSha256,
      payload,
      signatureB64: sigBuf.toString("base64"),
      publicKeyPem: ed.publicKeyPem,
    };
  }

  public verifyCertificate(cert: SignedEd25519Certificate, overridePublicKeyPem?: string): CertificateVerificationResult {
    return verifyEd25519CertificateOffline(cert, overridePublicKeyPem ?? this.keyring.ed25519.publicKeyPem);
  }
}
