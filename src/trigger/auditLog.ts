/**
 * audit.log — durable, asynchronous write of one intercepted request to the ledger.
 *
 * Why this is a task and not an inline `await` in the API route:
 *
 *  - **The audit must not be able to fail the request.** If Supabase is briefly
 *    unavailable, the user still gets their answer; the write retries in the
 *    background instead of surfacing a 500 for something the user cannot act on.
 *  - **The audit must not be lost either.** An inline fire-and-forget promise in a
 *    serverless function dies when the response is returned. Trigger.dev owns the
 *    retry schedule and the dead-letter visibility, so "logged later" replaces
 *    "logged never".
 *  - **Encryption happens here, not at the call site**, so the plaintext original
 *    exists only in request memory and never crosses a queue boundary in the clear.
 *
 * The trade-off is honest: the ledger is eventually consistent, so a row can lag the
 * response by a second or two. For a compliance record that is the right trade;
 * for a real-time block decision it would not be, which is why the *decision* to
 * redact is synchronous and only the *record* of it is deferred.
 */
import { task, logger } from "@trigger.dev/sdk";
import { encrypt, keyFingerprint } from "../lib/crypto";
import { db } from "../lib/supabase";
import type { PiiCategory } from "../lib/dlp/detectors";
import type { Finding, RiskLevel } from "../lib/dlp/sanitize";

export interface AuditLogPayload {
  requestId: string;
  actor: string;
  /** Plaintext. Encrypted inside this task, never persisted as-is. */
  originalPrompt: string;
  sanitizedPrompt: string;
  findings: Finding[];
  categories: PiiCategory[];
  riskScore: number;
  riskLevel: RiskLevel;
  scanMs: number;
  llmResponse: string | null;
  model: string | null;
  inputTokens: number | null;
  outputTokens: number | null;
  upstreamLatencyMs: number | null;
  status: "completed" | "upstream_error" | "blocked";
  errorMessage: string | null;
}

export const auditLog = task({
  id: "audit.log",
  // Aggressive but bounded: a compliance record that never lands is a silent
  // control failure, so retry hard — then let it dead-letter loudly rather than
  // spin forever.
  retry: { maxAttempts: 5, minTimeoutInMs: 1_000, maxTimeoutInMs: 30_000, factor: 2 },
  run: async (payload: AuditLogPayload) => {
    const supabase = db();

    const { data: event, error } = await supabase
      .from("audit_events")
      .insert({
        request_id: payload.requestId,
        actor: payload.actor,
        original_prompt_encrypted: encrypt(payload.originalPrompt),
        encryption_key_id: keyFingerprint(),
        sanitized_prompt: payload.sanitizedPrompt,
        flagged_categories: payload.categories,
        finding_count: payload.findings.length,
        risk_score: payload.riskScore,
        risk_level: payload.riskLevel,
        llm_response: payload.llmResponse,
        model: payload.model,
        input_tokens: payload.inputTokens,
        output_tokens: payload.outputTokens,
        scan_ms: payload.scanMs,
        upstream_latency_ms: payload.upstreamLatencyMs,
        status: payload.status,
        error_message: payload.errorMessage,
      })
      .select("id")
      .single();

    if (error) {
      // 23505 = unique_violation on request_id. That means a previous attempt of
      // this same task already wrote the row, so the retry has nothing to do.
      // Treating it as success is what makes this task safely idempotent.
      if (error.code === "23505") {
        logger.info("audit.log: already recorded, skipping", {
          requestId: payload.requestId,
        });
        return { outcome: "duplicate", requestId: payload.requestId };
      }
      throw new Error(`audit_events insert failed: ${error.message}`);
    }

    if (payload.findings.length > 0) {
      const { error: findingsError } = await supabase.from("audit_findings").insert(
        payload.findings.map((f) => ({
          event_id: event.id,
          category: f.category,
          severity: f.severity,
          start_offset: f.start,
          end_offset: f.end,
          value_length: f.length,
          fingerprint: f.fingerprint,
          meta: f.meta ?? {},
        })),
      );

      // The event row is the compliance-critical record and it already landed.
      // Failing the whole task here would retry the event insert too, which the
      // unique constraint would then reject — so log loudly and keep the event.
      if (findingsError) {
        logger.error("audit.log: findings insert failed", {
          requestId: payload.requestId,
          error: findingsError.message,
        });
      }
    }

    logger.info("audit.log: recorded", {
      requestId: payload.requestId,
      riskLevel: payload.riskLevel,
      findings: payload.findings.length,
    });

    return {
      outcome: "recorded",
      eventId: event.id,
      findings: payload.findings.length,
    };
  },
});
