/**
 * The interception core: raw prompt in, sanitized prompt + findings out.
 *
 * Design constraints this file exists to satisfy:
 *
 *  1. **Never emit the sensitive value.** A finding records category, position,
 *     length, and a truncated SHA-256 fingerprint — never the matched text. The
 *     fingerprint lets an analyst correlate "this same card appeared in 14 prompts"
 *     without the ledger itself becoming the breach.
 *  2. **Resolve overlaps deterministically.** A bare 9-digit run matches both SSN
 *     and US_PASSPORT; a card number contains substrings a phone detector likes.
 *     Emitting both would double-count risk and corrupt the redacted output, so
 *     exactly one detector wins per span — highest severity, then longest match.
 *  3. **Single pass, offset-safe.** Redaction walks the accepted spans left to right
 *     and rebuilds the string once. Naive `String.replace` per finding would shift
 *     every subsequent offset and silently corrupt overlapping edits.
 */
import { createHash } from "node:crypto";
import {
  DETECTORS,
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
  type PiiCategory,
  type Severity,
} from "./detectors";

export const REDACTION_TOKEN = "<PII_REDACTED>";

export type RiskLevel = "none" | "low" | "medium" | "high" | "critical";

export interface Finding {
  category: PiiCategory;
  label: string;
  severity: Severity;
  /** Inclusive start offset in the original prompt. */
  start: number;
  /** Exclusive end offset in the original prompt. */
  end: number;
  /** Character length of the matched value. */
  length: number;
  /**
   * First 12 hex chars of SHA-256(value). Correlates repeat offenders across
   * prompts without storing anything reversible.
   */
  fingerprint: string;
  meta?: Record<string, string>;
}

export interface SanitizeOptions {
  /**
   * Emit typed tokens (`<SSN_REDACTED>`) instead of the generic `<PII_REDACTED>`.
   * Typed tokens preserve enough structure for the model to write a coherent reply
   * ("I need your <SSN_REDACTED>" reads better than three identical placeholders),
   * at the cost of telling the provider which category was present. Off by default:
   * the safer posture is the one that leaks nothing, including metadata.
   */
  labeled?: boolean;
  /** Categories to skip. Useful for tenants who legitimately need e.g. emails to pass. */
  ignore?: PiiCategory[];
}

export interface SanitizeResult {
  original: string;
  sanitized: string;
  findings: Finding[];
  /** Distinct categories detected, in descending severity order. */
  categories: PiiCategory[];
  /** 0-100. Sum of severity weights, capped. */
  riskScore: number;
  riskLevel: RiskLevel;
  /** True when nothing was detected and `sanitized === original`. */
  clean: boolean;
  /** Wall-clock cost of the scan, for the latency budget shown in the dashboard. */
  scanMs: number;
}

interface Candidate extends Omit<Finding, "fingerprint"> {
  value: string;
}

function fingerprint(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}

function riskLevelFor(score: number, findings: Finding[]): RiskLevel {
  if (findings.length === 0) return "none";
  // A single critical finding is a critical event regardless of score arithmetic —
  // one leaked SSN is not "medium risk" just because it was the only thing in the prompt.
  if (findings.some((f) => f.severity === "critical")) return "critical";
  if (score >= 60) return "high";
  if (score >= 25) return "medium";
  return "low";
}

/**
 * Collect every regex hit from every enabled detector, applying each detector's
 * own validator. Produces overlapping candidates by design — `resolveOverlaps`
 * arbitrates.
 */
function collectCandidates(text: string, ignore: Set<PiiCategory>): Candidate[] {
  const out: Candidate[] = [];

  for (const detector of DETECTORS) {
    if (ignore.has(detector.category)) continue;

    // Fresh regex per scan: /g regexes carry mutable lastIndex, so sharing one
    // across calls makes results depend on call order. This bug is invisible in a
    // single-prompt test and appears under concurrency.
    const re = new RegExp(detector.pattern.source, detector.pattern.flags);

    for (const match of text.matchAll(re)) {
      const value = match[0];
      const start = match.index ?? 0;
      if (detector.validate && !detector.validate(value)) continue;

      out.push({
        category: detector.category,
        label: detector.label,
        severity: detector.severity,
        start,
        end: start + value.length,
        length: value.length,
        value,
        meta: detector.meta?.(value),
      });
    }
  }

  return out;
}

/**
 * Keep the strongest claim on each span. Sort by severity, then length, then
 * position; accept greedily, discarding anything that intersects an accepted span.
 */
function resolveOverlaps(candidates: Candidate[]): Candidate[] {
  const ranked = [...candidates].sort((a, b) => {
    const sev = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sev !== 0) return sev;
    const len = b.length - a.length;
    if (len !== 0) return len;
    return a.start - b.start;
  });

  const accepted: Candidate[] = [];
  for (const c of ranked) {
    const overlaps = accepted.some((a) => c.start < a.end && a.start < c.end);
    if (!overlaps) accepted.push(c);
  }

  return accepted.sort((a, b) => a.start - b.start);
}

/**
 * Scan a prompt, redact every detected value, and return both the safe payload
 * and the evidence needed to audit the decision.
 */
export function sanitize(input: string, options: SanitizeOptions = {}): SanitizeResult {
  const started = performance.now();
  const text = input ?? "";
  const ignore = new Set(options.ignore ?? []);

  const accepted = resolveOverlaps(collectCandidates(text, ignore));

  // Rebuild the string once, walking accepted spans in order.
  let sanitized = "";
  let cursor = 0;
  const findings: Finding[] = [];

  for (const c of accepted) {
    sanitized += text.slice(cursor, c.start);
    sanitized += options.labeled ? `<${c.category}_REDACTED>` : REDACTION_TOKEN;
    cursor = c.end;

    findings.push({
      category: c.category,
      label: c.label,
      severity: c.severity,
      start: c.start,
      end: c.end,
      length: c.length,
      fingerprint: fingerprint(c.value),
      meta: c.meta,
    });
  }
  sanitized += text.slice(cursor);

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0),
  );

  const categories = [...new Set(findings.map((f) => f.category))].sort((a, b) => {
    const sa = findings.find((f) => f.category === a)!.severity;
    const sb = findings.find((f) => f.category === b)!.severity;
    return SEVERITY_RANK[sb] - SEVERITY_RANK[sa];
  });

  return {
    original: text,
    sanitized,
    findings,
    categories,
    riskScore,
    riskLevel: riskLevelFor(riskScore, findings),
    clean: findings.length === 0,
    scanMs: Math.round((performance.now() - started) * 1000) / 1000,
  };
}
