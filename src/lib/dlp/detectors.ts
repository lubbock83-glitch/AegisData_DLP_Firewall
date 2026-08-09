/**
 * PII detector registry.
 *
 * Each detector is a regex plus an optional `validate` predicate. The regex casts a
 * deliberately wide net; `validate` decides whether a match is real. Splitting the two
 * is what makes the catch rate high without drowning the ledger in false positives —
 * a 16-digit run is only a card if it passes Luhn, and `123-45-6789` is only an SSN
 * if it avoids the ranges the SSA never issued.
 *
 * Severity drives the risk score in `sanitize.ts`. It reflects blast radius if the
 * value reached a third-party model provider, not how hard the value was to find.
 */
import { isLuhnValid, cardNetwork } from "./luhn";

export type Severity = "critical" | "high" | "medium" | "low";

export type PiiCategory =
  | "SSN"
  | "CREDIT_CARD"
  | "EMAIL"
  | "PHONE"
  | "IP_ADDRESS"
  | "API_KEY"
  | "IBAN"
  | "DATE_OF_BIRTH"
  | "US_PASSPORT";

export interface Detector {
  category: PiiCategory;
  label: string;
  severity: Severity;
  pattern: RegExp;
  /** Return false to reject a regex hit as a false positive. */
  validate?: (match: string) => boolean;
  /** Non-sensitive metadata recorded alongside the finding (never the value itself). */
  meta?: (match: string) => Record<string, string> | undefined;
}

/**
 * Social Security Numbers.
 *
 * The negative lookaheads encode ranges the SSA has never issued: area 000, 666,
 * and 900-999; group 00; serial 0000. This is what keeps ordinary formatted numbers
 * (`000-00-0000` placeholders, version strings) out of the ledger.
 */
const SSN = /\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b/g;

/**
 * Payment card numbers, 13-19 digits, optionally separated by spaces or hyphens.
 * The Luhn check in `validate` is doing the real work — see luhn.ts.
 */
const CREDIT_CARD = /\b(?:\d[ -]*?){13,19}\b/g;

/** RFC 5322 is not worth implementing in full; this covers real-world addresses. */
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

/** NANP and E.164 phone numbers. */
const PHONE =
  /(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}\b|\+(?:[0-9][-.\s]?){7,14}[0-9]\b/g;

/** IPv4 and IPv6. Internal addressing is a real exfiltration concern for infra prompts. */
const IP_ADDRESS =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b|\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b/g;

/**
 * Provider credentials. Pasting a key into a prompt is one of the most common
 * real-world leaks, and unlike an SSN it is immediately, silently exploitable.
 */
const API_KEY =
  // Length bounds are open-ended (`{n,}`) on purpose. Providers lengthen key
  // formats without notice, and a DLP detector that silently stops matching after
  // a vendor adds two characters is worse than one that occasionally over-matches.
  /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g;

/** IBAN — 2-letter country, 2 check digits, up to 30 alphanumerics. */
const IBAN = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;

/** Dates of birth in common written forms. Quasi-identifier: re-identifying in combination. */
const DATE_OF_BIRTH =
  /\b(?:0?[1-9]|1[0-2])[\/\-.](?:0?[1-9]|[12]\d|3[01])[\/\-.](?:19|20)\d{2}\b|\b(?:19|20)\d{2}[\/\-.](?:0?[1-9]|1[0-2])[\/\-.](?:0?[1-9]|[12]\d|3[01])\b/g;

/** US passport: 9 digits, or 1 letter + 8 digits (post-2021 issuance). */
const US_PASSPORT = /\b(?:[A-Z]\d{8}|\d{9})\b/g;

/**
 * IBAN mod-97 check (ISO 7064). Without it, any uppercase alphanumeric run that
 * happens to start with two letters and two digits would be flagged.
 */
function isIbanValid(raw: string): boolean {
  const s = raw.replace(/\s/g, "").toUpperCase();
  if (s.length < 15 || s.length > 34) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  const numeric = rearranged.replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55));
  // Chunked modulo — the full value overflows Number.MAX_SAFE_INTEGER.
  let remainder = 0;
  for (const digit of numeric) {
    remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

export const DETECTORS: Detector[] = [
  {
    category: "SSN",
    label: "Social Security Number",
    severity: "critical",
    pattern: SSN,
  },
  {
    category: "CREDIT_CARD",
    label: "Payment Card Number",
    severity: "critical",
    pattern: CREDIT_CARD,
    validate: (m) => {
      const digits = m.replace(/[\s-]/g, "");
      return digits.length >= 13 && digits.length <= 19 && isLuhnValid(digits);
    },
    meta: (m) => ({ network: cardNetwork(m) }),
  },
  {
    category: "API_KEY",
    label: "API Credential",
    severity: "critical",
    pattern: API_KEY,
  },
  {
    category: "IBAN",
    label: "Bank Account (IBAN)",
    severity: "critical",
    pattern: IBAN,
    validate: isIbanValid,
  },
  {
    category: "US_PASSPORT",
    label: "Passport Number",
    severity: "high",
    pattern: US_PASSPORT,
  },
  {
    category: "EMAIL",
    label: "Email Address",
    severity: "high",
    pattern: EMAIL,
  },
  {
    category: "PHONE",
    label: "Phone Number",
    severity: "medium",
    pattern: PHONE,
  },
  {
    category: "DATE_OF_BIRTH",
    label: "Date of Birth",
    severity: "medium",
    pattern: DATE_OF_BIRTH,
  },
  {
    category: "IP_ADDRESS",
    label: "IP Address",
    severity: "low",
    pattern: IP_ADDRESS,
  },
];

/** Points contributed per finding, summed and capped to produce a 0-100 risk score. */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 40,
  high: 20,
  medium: 10,
  low: 4,
};

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};
