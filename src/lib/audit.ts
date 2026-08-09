/**
 * Audit dispatch with graceful degradation.
 *
 * Three tiers, tried in order:
 *   1. Trigger.dev  — durable queue with retries. The production path.
 *   2. Direct write — Supabase configured but no Trigger.dev key. Correct, just
 *                     without the retry guarantees.
 *   3. Skipped      — neither configured. The proxy still sanitizes and answers;
 *                     the response carries `audit: "skipped"` so the dashboard can
 *                     say so out loud rather than implying a record exists.
 *
 * Tier 3 is why this repo is runnable with only an Anthropic key. Silently
 * pretending to log would be worse than not logging, so the tier is always
 * reported back to the caller.
 */
import { auditLog, type AuditLogPayload } from "../trigger/auditLog";
import { encrypt, keyFingerprint, isEncryptionConfigured } from "./crypto";
import { db, isSupabaseConfigured } from "./supabase";

export type AuditMode = "queued" | "direct" | "skipped" | "failed";

function isTriggerConfigured(): boolean {
  return Boolean(process.env.TRIGGER_SECRET_KEY);
}

/** Write the ledger row inline. Used when Supabase exists but Trigger.dev does not. */
async function writeDirect(payload: AuditLogPayload): Promise<void> {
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

  if (error) throw new Error(error.message);

  if (payload.findings.length > 0) {
    await supabase.from("audit_findings").insert(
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
  }
}

/**
 * Record one intercepted request. Never throws — an audit failure must not turn a
 * successful, correctly-sanitized response into an error for the user. Failures are
 * reported through the return value and the server log instead.
 */
export async function recordAudit(payload: AuditLogPayload): Promise<AuditMode> {
  if (!isSupabaseConfigured() || !isEncryptionConfigured()) return "skipped";

  try {
    if (isTriggerConfigured()) {
      await auditLog.trigger(payload, { idempotencyKey: payload.requestId });
      return "queued";
    }
    await writeDirect(payload);
    return "direct";
  } catch (error) {
    console.error("[aegis] audit write failed", {
      requestId: payload.requestId,
      error: error instanceof Error ? error.message : error,
    });
    return "failed";
  }
}
