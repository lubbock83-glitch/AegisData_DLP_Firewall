/**
 * Envelope encryption for the original (pre-redaction) prompt.
 *
 * The compliance requirement is contradictory on its face: retain the original
 * prompt as evidence, but don't hold a plaintext store of exactly the sensitive
 * data the product exists to stop. AES-256-GCM resolves it — the ledger row is
 * useless without a key held outside the database, and GCM's auth tag means a
 * tampered row fails to decrypt rather than decrypting to something plausible.
 *
 * Key custody is the real control here, and it lives outside this file: in
 * production `AEGIS_ENCRYPTION_KEY` belongs in a KMS/secrets manager with rotation,
 * not an env var. The `v1:` prefix on every ciphertext exists so a future key
 * rotation or algorithm change can be rolled out without a migration.
 */
import { createCipheriv, createDecipheriv, randomBytes, createHash } from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const IV_BYTES = 12; // 96-bit nonce — the size GCM is defined for.
const VERSION = "v1";

export class EncryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EncryptionError";
  }
}

/**
 * Resolve the 32-byte key. Accepts base64 or hex so operators aren't forced into
 * one encoding by the deployment platform's secret UI.
 */
function loadKey(): Buffer {
  const raw = process.env.AEGIS_ENCRYPTION_KEY;
  if (!raw) {
    throw new EncryptionError(
      "AEGIS_ENCRYPTION_KEY is not set. Generate one with: openssl rand -base64 32",
    );
  }

  let key: Buffer;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    key = Buffer.from(raw, "hex");
  } else {
    key = Buffer.from(raw, "base64");
  }

  if (key.length !== 32) {
    throw new EncryptionError(
      `AEGIS_ENCRYPTION_KEY must decode to exactly 32 bytes (got ${key.length}). ` +
        "Generate one with: openssl rand -base64 32",
    );
  }
  return key;
}

/**
 * Encrypt to `v1:<iv>:<authTag>:<ciphertext>`, all base64.
 *
 * A fresh random IV per call is mandatory, not stylistic: reusing an IV under the
 * same key in GCM leaks the XOR of the plaintexts and destroys the authentication
 * guarantee entirely.
 */
export function encrypt(plaintext: string): string {
  const key = loadKey();
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, iv);

  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return [
    VERSION,
    iv.toString("base64"),
    authTag.toString("base64"),
    ciphertext.toString("base64"),
  ].join(":");
}

/** Reverse of `encrypt`. Throws if the payload was tampered with or the key is wrong. */
export function decrypt(payload: string): string {
  const key = loadKey();
  const parts = payload.split(":");
  if (parts.length !== 4 || parts[0] !== VERSION) {
    throw new EncryptionError("Malformed ciphertext envelope");
  }

  const [, ivB64, tagB64, dataB64] = parts;
  const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(ivB64, "base64"));
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));

  try {
    return Buffer.concat([
      decipher.update(Buffer.from(dataB64, "base64")),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    // GCM final() throws when the auth tag doesn't match — wrong key, or the row
    // was modified after it was written.
    throw new EncryptionError("Decryption failed: authentication tag mismatch");
  }
}

/**
 * Non-secret identifier for the active key, recorded on every ledger row.
 * After a rotation this tells you which rows still need the old key to read.
 */
export function keyFingerprint(): string {
  return createHash("sha256").update(loadKey()).digest("hex").slice(0, 8);
}

export function isEncryptionConfigured(): boolean {
  try {
    loadKey();
    return true;
  } catch {
    return false;
  }
}
