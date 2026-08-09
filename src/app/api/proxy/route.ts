/**
 * POST /api/proxy — the interception point.
 *
 * Order of operations is the whole product:
 *
 *   sanitize  →  policy gate  →  forward  →  respond  →  audit (async)
 *
 * Sanitization is synchronous and unconditional. There is no branch in which a raw
 * prompt reaches `complete()` — the only value passed to the provider is the output
 * of `sanitize()`. Auditing runs after the response is assembled so a logging
 * outage degrades the evidence trail, never the user's request.
 */
import { NextResponse } from "next/server";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { sanitize } from "@/lib/dlp/sanitize";
import { complete, UpstreamError, isClaudeConfigured } from "@/lib/claude";
import { recordAudit } from "@/lib/audit";

// Node runtime, not Edge: the sanitizer and the crypto envelope both use node:crypto.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const RequestSchema = z.object({
  prompt: z.string().min(1, "prompt is required").max(50_000),
  actor: z.string().max(120).optional(),
  /** Emit typed tokens (<SSN_REDACTED>) instead of the generic one. */
  labeled: z.boolean().optional(),
});

/**
 * Optional hard stop. When enabled, a critical-severity finding means the prompt is
 * never forwarded at all — redaction is not considered sufficient mitigation. Off by
 * default because it is a policy decision, not a technical one.
 */
function shouldBlock(riskLevel: string): boolean {
  return process.env.AEGIS_BLOCK_ON_CRITICAL === "true" && riskLevel === "critical";
}

export async function POST(request: Request) {
  const requestId = randomUUID();

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Malformed JSON body" }, { status: 400 });
  }

  const parsed = RequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid request", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const { prompt, actor = "anonymous", labeled = false } = parsed.data;

  // 1. Sanitize. Always, before anything else touches the text.
  const scan = sanitize(prompt, { labeled });

  const baseResponse = {
    requestId,
    sanitizedPrompt: scan.sanitized,
    findings: scan.findings,
    categories: scan.categories,
    riskScore: scan.riskScore,
    riskLevel: scan.riskLevel,
    clean: scan.clean,
    scanMs: scan.scanMs,
  };

  // 2. Policy gate.
  if (shouldBlock(scan.riskLevel)) {
    const auditMode = await recordAudit({
      requestId,
      actor,
      originalPrompt: prompt,
      sanitizedPrompt: scan.sanitized,
      findings: scan.findings,
      categories: scan.categories,
      riskScore: scan.riskScore,
      riskLevel: scan.riskLevel,
      scanMs: scan.scanMs,
      llmResponse: null,
      model: null,
      inputTokens: null,
      outputTokens: null,
      upstreamLatencyMs: null,
      status: "blocked",
      errorMessage: "Blocked by policy: critical-severity PII detected",
    });

    return NextResponse.json(
      {
        ...baseResponse,
        status: "blocked",
        response: null,
        audit: auditMode,
        message:
          "Request blocked by policy. Critical-severity data was detected and AEGIS_BLOCK_ON_CRITICAL is enabled.",
      },
      { status: 403 },
    );
  }

  if (!isClaudeConfigured()) {
    return NextResponse.json(
      {
        ...baseResponse,
        status: "not_configured",
        response: null,
        audit: "skipped" as const,
        message:
          "Sanitization ran, but ANTHROPIC_API_KEY is not set so the prompt was not forwarded.",
      },
      { status: 503 },
    );
  }

  // 3. Forward the sanitized payload — never `prompt`.
  try {
    const result = await complete(scan.sanitized);

    const auditMode = await recordAudit({
      requestId,
      actor,
      originalPrompt: prompt,
      sanitizedPrompt: scan.sanitized,
      findings: scan.findings,
      categories: scan.categories,
      riskScore: scan.riskScore,
      riskLevel: scan.riskLevel,
      scanMs: scan.scanMs,
      llmResponse: result.text,
      model: result.model,
      inputTokens: result.inputTokens,
      outputTokens: result.outputTokens,
      upstreamLatencyMs: result.latencyMs,
      status: "completed",
      errorMessage: null,
    });

    return NextResponse.json({
      ...baseResponse,
      status: "completed",
      response: result.text,
      model: result.model,
      inputTokens: result.inputTokens,
      outputTokens: result.outputTokens,
      upstreamLatencyMs: result.latencyMs,
      audit: auditMode,
    });
  } catch (error) {
    const message =
      error instanceof UpstreamError ? error.message : "Unexpected upstream failure";

    // The interception still happened and is still worth recording — an audit trail
    // that only contains successes is not an audit trail.
    const auditMode = await recordAudit({
      requestId,
      actor,
      originalPrompt: prompt,
      sanitizedPrompt: scan.sanitized,
      findings: scan.findings,
      categories: scan.categories,
      riskScore: scan.riskScore,
      riskLevel: scan.riskLevel,
      scanMs: scan.scanMs,
      llmResponse: null,
      model: null,
      inputTokens: null,
      outputTokens: null,
      upstreamLatencyMs: null,
      status: "upstream_error",
      errorMessage: message,
    });

    return NextResponse.json(
      { ...baseResponse, status: "upstream_error", response: null, audit: auditMode, message },
      { status: 502 },
    );
  }
}
