/**
 * Envelope encryption tests.
 *
 * The properties that matter for a compliance store are: it round-trips, it is
 * non-deterministic (so two identical prompts don't produce identical ciphertext
 * and leak equality), and it *fails* rather than silently returning garbage when
 * a row has been tampered with.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { randomBytes } from "node:crypto";
import { encrypt, decrypt, keyFingerprint, isEncryptionConfigured, EncryptionError } from "../src/lib/crypto";

beforeAll(() => {
  process.env.AEGIS_ENCRYPTION_KEY = randomBytes(32).toString("base64");
});

describe("encrypt / decrypt", () => {
  it("round-trips a prompt", () => {
    const plain = "SSN 123-45-6789 and card 4242424242424242";
    expect(decrypt(encrypt(plain))).toBe(plain);
  });

  it("round-trips unicode and newlines", () => {
    const plain = "Ünïcödé — line one\nline two\t\u{1F510}";
    expect(decrypt(encrypt(plain))).toBe(plain);
  });

  it("round-trips an empty string", () => {
    expect(decrypt(encrypt(""))).toBe("");
  });

  it("round-trips a large payload", () => {
    const plain = "x".repeat(50_000);
    expect(decrypt(encrypt(plain))).toBe(plain);
  });

  it("produces different ciphertext for identical plaintext", () => {
    // A fresh IV per call is mandatory: a deterministic envelope would let anyone
    // with read access to the ledger tell which prompts were identical.
    expect(encrypt("same input")).not.toBe(encrypt("same input"));
  });

  it("emits a versioned four-part envelope", () => {
    const parts = encrypt("test").split(":");
    expect(parts).toHaveLength(4);
    expect(parts[0]).toBe("v1");
  });
});

describe("tamper resistance", () => {
  it("rejects a modified ciphertext body", () => {
    const envelope = encrypt("sensitive value");
    const parts = envelope.split(":");
    const bytes = Buffer.from(parts[3], "base64");
    bytes[0] ^= 0xff; // flip a bit
    parts[3] = bytes.toString("base64");

    expect(() => decrypt(parts.join(":"))).toThrow(EncryptionError);
  });

  it("rejects a modified auth tag", () => {
    const parts = encrypt("sensitive value").split(":");
    const tag = Buffer.from(parts[2], "base64");
    tag[0] ^= 0xff;
    parts[2] = tag.toString("base64");

    expect(() => decrypt(parts.join(":"))).toThrow(EncryptionError);
  });

  it("rejects a malformed envelope", () => {
    expect(() => decrypt("not-an-envelope")).toThrow(EncryptionError);
    expect(() => decrypt("v2:a:b:c")).toThrow(EncryptionError);
  });

  it("rejects decryption under a different key", () => {
    const envelope = encrypt("secret");
    const original = process.env.AEGIS_ENCRYPTION_KEY;
    process.env.AEGIS_ENCRYPTION_KEY = randomBytes(32).toString("base64");

    expect(() => decrypt(envelope)).toThrow(EncryptionError);

    process.env.AEGIS_ENCRYPTION_KEY = original;
  });
});

describe("key handling", () => {
  it("accepts a hex-encoded key", () => {
    const original = process.env.AEGIS_ENCRYPTION_KEY;
    process.env.AEGIS_ENCRYPTION_KEY = randomBytes(32).toString("hex");

    expect(decrypt(encrypt("hex key works"))).toBe("hex key works");

    process.env.AEGIS_ENCRYPTION_KEY = original;
  });

  it("rejects a key of the wrong length", () => {
    const original = process.env.AEGIS_ENCRYPTION_KEY;
    process.env.AEGIS_ENCRYPTION_KEY = randomBytes(16).toString("base64");

    expect(() => encrypt("too short")).toThrow(/32 bytes/);

    process.env.AEGIS_ENCRYPTION_KEY = original;
  });

  it("reports configuration state", () => {
    expect(isEncryptionConfigured()).toBe(true);

    const original = process.env.AEGIS_ENCRYPTION_KEY;
    delete process.env.AEGIS_ENCRYPTION_KEY;
    expect(isEncryptionConfigured()).toBe(false);

    process.env.AEGIS_ENCRYPTION_KEY = original;
  });

  it("produces a stable, non-secret key fingerprint", () => {
    const fp = keyFingerprint();
    expect(fp).toHaveLength(8);
    expect(fp).toBe(keyFingerprint());
    expect(process.env.AEGIS_ENCRYPTION_KEY).not.toContain(fp);
  });
});
