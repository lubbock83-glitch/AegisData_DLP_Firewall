/**
 * Luhn (mod-10) checksum.
 *
 * A 16-digit regex match is not a credit card. Order numbers, tracking IDs, and
 * timestamps all satisfy `\d{16}`. Requiring a valid Luhn checksum is what turns
 * a noisy pattern into a usable detector: it eliminates ~90% of random digit runs
 * while every real PAN passes by construction.
 */
export function isLuhnValid(digits: string): boolean {
  const clean = digits.replace(/[\s-]/g, "");
  if (!/^\d+$/.test(clean) || clean.length < 12 || clean.length > 19) return false;

  let sum = 0;
  let double = false;

  // Walk right to left, doubling every second digit.
  for (let i = clean.length - 1; i >= 0; i--) {
    let d = clean.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }

  return sum % 10 === 0;
}

/**
 * Identify the card network from the IIN (issuer identification number).
 * Used for audit metadata only — never to decide whether to redact.
 */
export function cardNetwork(digits: string): string {
  const n = digits.replace(/[\s-]/g, "");
  if (/^4\d{12}(\d{3})?(\d{3})?$/.test(n)) return "visa";
  if (/^(5[1-5]\d{4}|222[1-9]\d{2}|22[3-9]\d{3}|2[3-6]\d{4}|27[01]\d{3}|2720\d{2})\d{10}$/.test(n)) return "mastercard";
  if (/^3[47]\d{13}$/.test(n)) return "amex";
  if (/^(6011|65\d{2}|64[4-9]\d)\d{12}$/.test(n)) return "discover";
  // Diners Club is classically 14 digits, but Discover-issued co-brands are 16.
  if (/^3(?:0[0-5]|[68]\d)\d{11}(?:\d{2})?$/.test(n)) return "diners";
  if (/^(2131|1800|35\d{3})\d{11}$/.test(n)) return "jcb";
  return "unknown";
}
