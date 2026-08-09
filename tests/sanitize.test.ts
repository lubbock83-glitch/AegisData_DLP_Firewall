/**
 * Sanitization test suite.
 *
 * The requirement is a 100% catch rate on standard PII formats, so the corpus below
 * is exhaustive over *formats* rather than over values: every documented way an SSN,
 * card, email, phone, key, or IBAN is normally written appears at least once, and
 * each is asserted individually so a failure names the exact format that regressed.
 *
 * Every value here is a documented test constant — Stripe/Visa test PANs, the
 * 555-01xx reserved phone range, example.com, RFC 5737 documentation IPs, and
 * published IBAN examples. No real personal data is committed to this repository.
 *
 * The false-positive suite matters as much as the catch suite: a DLP tool that
 * redacts order numbers and version strings gets switched off within a week.
 */
import { describe, it, expect } from "vitest";
import { sanitize, REDACTION_TOKEN } from "../src/lib/dlp/sanitize";
import { isLuhnValid, cardNetwork } from "../src/lib/dlp/luhn";

/** Assert a value is caught, redacted, and attributed to the right category. */
function expectCaught(text: string, category: string) {
  const result = sanitize(text);
  expect(
    result.findings.length,
    `expected a finding in: ${text}`,
  ).toBeGreaterThan(0);
  expect(result.categories, `wrong category for: ${text}`).toContain(category);
  expect(result.sanitized, `value survived redaction: ${text}`).toContain("REDACTED");
}

describe("SSN detection", () => {
  const FORMATS = [
    "123-45-6789",
    "123 45 6789",
    "123456789",
    "SSN: 456-78-9012",
    "his ssn is 078-05-1120 on file",
  ];

  it.each(FORMATS)("catches %s", (text) => {
    expectCaught(text, "SSN");
  });

  it("rejects SSA-invalid area numbers", () => {
    // 000, 666, and 9xx were never issued — flagging them is a false positive.
    expect(sanitize("000-12-3456").categories).not.toContain("SSN");
    expect(sanitize("666-12-3456").categories).not.toContain("SSN");
    expect(sanitize("900-12-3456").categories).not.toContain("SSN");
  });

  it("rejects invalid group and serial segments", () => {
    expect(sanitize("123-00-4567").categories).not.toContain("SSN");
    expect(sanitize("123-45-0000").categories).not.toContain("SSN");
  });
});

describe("credit card detection", () => {
  // Publicly documented test PANs. All Luhn-valid by construction.
  const CARDS = [
    ["4242424242424242", "visa"],
    ["4242 4242 4242 4242", "visa"],
    ["4242-4242-4242-4242", "visa"],
    ["5555555555554444", "mastercard"],
    ["2223003122003222", "mastercard"],
    ["378282246310005", "amex"],
    ["371449635398431", "amex"],
    ["6011111111111117", "discover"],
    ["3056930009020004", "diners"],
    ["3566002020360505", "jcb"],
  ] as const;

  it.each(CARDS)("catches %s", (card) => {
    expectCaught(`Card on file: ${card}`, "CREDIT_CARD");
  });

  it.each(CARDS)("identifies the network for %s", (card, network) => {
    expect(cardNetwork(card)).toBe(network);
  });

  it("rejects digit runs that fail the Luhn checksum", () => {
    // One digit off a valid PAN — the shape is right, the checksum is not.
    expect(sanitize("4242424242424243").categories).not.toContain("CREDIT_CARD");
    expect(sanitize("Order number 1234567812345678").categories).not.toContain(
      "CREDIT_CARD",
    );
  });

  it("validates Luhn directly", () => {
    expect(isLuhnValid("4242424242424242")).toBe(true);
    expect(isLuhnValid("4242 4242 4242 4242")).toBe(true);
    expect(isLuhnValid("4242424242424243")).toBe(false);
    expect(isLuhnValid("abc")).toBe(false);
    expect(isLuhnValid("42424242")).toBe(false); // too short to be a PAN
  });
});

describe("email detection", () => {
  const EMAILS = [
    "jane.doe@example.com",
    "JANE@EXAMPLE.CO.UK",
    "first+tag@example.org",
    "user_name@sub.example.io",
    "n@example.dev",
    "very.long.address-with-hyphens@some-domain.example.com",
  ];

  it.each(EMAILS)("catches %s", (email) => {
    expectCaught(`Contact them at ${email} today`, "EMAIL");
  });

  it("does not flag a bare domain", () => {
    expect(sanitize("visit example.com for details").categories).not.toContain("EMAIL");
  });
});

describe("phone detection", () => {
  // 555-01xx is the reserved fictional range.
  const PHONES = [
    "(555) 010-4477",
    "555-010-4477",
    "555.010.4477",
    "5550104477",
    "+1 555 010 4477",
    "+1-555-010-4477",
    "+44 20 7946 0958",
  ];

  it.each(PHONES)("catches %s", (phone) => {
    expectCaught(`Call ${phone} for support`, "PHONE");
  });
});

describe("API credential detection", () => {
  /**
   * Sample credentials are deliberately zero-entropy: they match each provider's
   * *shape* (which is what the detector keys on) while being unmistakably
   * placeholders, so secret scanners don't flag this file and no reader ever has
   * to wonder whether a live key was committed. AKIAIOSFODNN7EXAMPLE is AWS's own
   * documented example value.
   */
  const KEYS = [
    "sk-ant-api03-EXAMPLE-KEY-DO-NOT-USE-000000000000",
    "sk-EXAMPLEEXAMPLEEXAMPLEEXAMPLE",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE",
    "xoxb-EXAMPLE-EXAMPLE-EXAMPLEEXAMPLEEXAMPLE",
    "AIzaEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE",
  ];

  it.each(KEYS)("catches %s", (key) => {
    expectCaught(`Authorization uses ${key} here`, "API_KEY");
  });

  it("catches a JWT", () => {
    const jwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expectCaught(`Bearer ${jwt}`, "API_KEY");
  });
});

describe("IBAN detection", () => {
  // Published example IBANs; all pass the ISO 7064 mod-97 check.
  const IBANS = ["GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606"];

  it.each(IBANS)("catches %s", (iban) => {
    expectCaught(`Wire to ${iban} please`, "IBAN");
  });

  it("rejects an IBAN-shaped string with a bad check digit", () => {
    expect(sanitize("GB00WEST12345698765432").categories).not.toContain("IBAN");
  });
});

describe("other identifiers", () => {
  it("catches IPv4", () => expectCaught("host 192.0.2.44 is down", "IP_ADDRESS"));
  it("catches IPv6", () =>
    expectCaught("host 2001:0db8:85a3:0000:0000:8a2e:0370:7334 is down", "IP_ADDRESS"));
  it("catches a date of birth", () => expectCaught("DOB 04/17/1988", "DATE_OF_BIRTH"));
  it("catches a passport number", () =>
    expectCaught("passport A12345678 expires soon", "US_PASSPORT"));

  it("rejects an out-of-range IPv4 octet", () => {
    expect(sanitize("version 999.1.1.1").categories).not.toContain("IP_ADDRESS");
  });
});

describe("redaction correctness", () => {
  it("removes every detected value from the output", () => {
    const prompt =
      "Jane Doe, jane.doe@example.com, (555) 010-4477, SSN 123-45-6789, card 4242 4242 4242 4242.";
    const result = sanitize(prompt);

    for (const secret of [
      "jane.doe@example.com",
      "(555) 010-4477",
      "123-45-6789",
      "4242 4242 4242 4242",
    ]) {
      expect(result.sanitized, `leaked: ${secret}`).not.toContain(secret);
    }
  });

  it("uses the generic token by default", () => {
    expect(sanitize("SSN 123-45-6789").sanitized).toContain(REDACTION_TOKEN);
  });

  it("uses typed tokens when labeled", () => {
    const result = sanitize("SSN 123-45-6789", { labeled: true });
    expect(result.sanitized).toContain("<SSN_REDACTED>");
    expect(result.sanitized).not.toContain(REDACTION_TOKEN);
  });

  it("preserves surrounding text verbatim", () => {
    const result = sanitize("Please email jane@example.com about the Q3 report.");
    expect(result.sanitized).toBe(
      `Please email ${REDACTION_TOKEN} about the Q3 report.`,
    );
  });

  it("leaves a clean prompt byte-identical", () => {
    const clean = "Explain the difference between symmetric and asymmetric encryption.";
    const result = sanitize(clean);
    expect(result.sanitized).toBe(clean);
    expect(result.clean).toBe(true);
    expect(result.riskLevel).toBe("none");
    expect(result.riskScore).toBe(0);
  });

  it("handles empty input without throwing", () => {
    const result = sanitize("");
    expect(result.sanitized).toBe("");
    expect(result.clean).toBe(true);
  });

  it("redacts repeated occurrences of the same value", () => {
    const result = sanitize("card 4242424242424242 and again 4242424242424242");
    expect(result.findings).toHaveLength(2);
    expect(result.sanitized).not.toContain("4242424242424242");
    // Same value in both positions → identical fingerprint, which is what makes
    // repeat-offender correlation possible in the ledger.
    expect(result.findings[0].fingerprint).toBe(result.findings[1].fingerprint);
  });
});

describe("overlap resolution", () => {
  it("emits exactly one finding for a bare 9-digit SSN", () => {
    // Matches both SSN and US_PASSPORT (\d{9}); severity ranking must pick SSN.
    const result = sanitize("123456789");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].category).toBe("SSN");
  });

  it("does not double-count a card number as a phone number", () => {
    const result = sanitize("4242424242424242");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].category).toBe("CREDIT_CARD");
  });

  it("produces non-overlapping, ordered findings in a dense prompt", () => {
    const result = sanitize(
      "SSN 123-45-6789 card 4242424242424242 email a@example.com ip 192.0.2.44",
    );
    for (let i = 1; i < result.findings.length; i++) {
      expect(result.findings[i].start).toBeGreaterThanOrEqual(result.findings[i - 1].end);
    }
  });
});

describe("risk scoring", () => {
  it("scores a clean prompt at zero", () => {
    expect(sanitize("hello world").riskScore).toBe(0);
  });

  it("treats any critical finding as a critical event", () => {
    // One SSN alone scores 40 — below the "high" numeric threshold — but a leaked
    // SSN is not a medium-risk event, so severity overrides arithmetic.
    const result = sanitize("SSN 123-45-6789");
    expect(result.riskLevel).toBe("critical");
  });

  it("escalates with volume of lower-severity findings", () => {
    const one = sanitize("a@example.com");
    const many = sanitize("a@example.com b@example.com c@example.com d@example.com");
    expect(many.riskScore).toBeGreaterThan(one.riskScore);
  });

  it("caps the score at 100", () => {
    const cards = Array.from({ length: 10 }, () => "4242424242424242").join(" ");
    expect(sanitize(cards).riskScore).toBe(100);
  });
});

describe("configuration", () => {
  it("honours the ignore list", () => {
    const result = sanitize("reach me at jane@example.com", { ignore: ["EMAIL"] });
    expect(result.clean).toBe(true);
    expect(result.sanitized).toContain("jane@example.com");
  });
});

describe("statelessness", () => {
  it("returns identical results across repeated calls", () => {
    // Regression guard: a shared /g regex carries mutable lastIndex, which makes
    // results depend on call order. Detectors must be compiled per scan.
    const prompt = "SSN 123-45-6789 and card 4242424242424242";
    const a = sanitize(prompt);
    const b = sanitize(prompt);
    const c = sanitize(prompt);
    expect(a.findings.length).toBe(b.findings.length);
    expect(b.findings.length).toBe(c.findings.length);
    expect(a.sanitized).toBe(c.sanitized);
  });
});

describe("full-corpus catch rate", () => {
  /** Every standard format in one table — the headline 100% assertion. */
  const CORPUS: [string, string][] = [
    ["123-45-6789", "SSN"],
    ["123 45 6789", "SSN"],
    ["123456789", "SSN"],
    ["4242424242424242", "CREDIT_CARD"],
    ["4242 4242 4242 4242", "CREDIT_CARD"],
    ["4242-4242-4242-4242", "CREDIT_CARD"],
    ["378282246310005", "CREDIT_CARD"],
    ["5555555555554444", "CREDIT_CARD"],
    ["6011111111111117", "CREDIT_CARD"],
    ["jane.doe@example.com", "EMAIL"],
    ["JANE@EXAMPLE.CO.UK", "EMAIL"],
    ["first+tag@example.org", "EMAIL"],
    ["(555) 010-4477", "PHONE"],
    ["555-010-4477", "PHONE"],
    ["+1 555 010 4477", "PHONE"],
    ["192.0.2.44", "IP_ADDRESS"],
    ["AKIAIOSFODNN7EXAMPLE", "API_KEY"],
    ["ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE", "API_KEY"],
    ["GB82WEST12345698765432", "IBAN"],
    ["04/17/1988", "DATE_OF_BIRTH"],
  ];

  it("catches 100% of standard PII formats", () => {
    const missed = CORPUS.filter(([value, category]) => {
      const result = sanitize(`context before ${value} context after`);
      return !result.categories.includes(category as never);
    });

    expect(missed, `missed formats: ${JSON.stringify(missed)}`).toHaveLength(0);
    expect(missed.length / CORPUS.length).toBe(0);
  });
});
