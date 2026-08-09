/**
 * The LLM handoff.
 *
 * This module is deliberately the only place in the codebase that talks to
 * Anthropic, and it accepts a *sanitized* string. The type signature is the
 * enforcement point: there is no code path that hands a raw prompt to a provider,
 * because no function here takes one.
 */
import Anthropic from "@anthropic-ai/sdk";

/** Default model. Override per-deployment with ANTHROPIC_MODEL. */
export const DEFAULT_MODEL = "claude-opus-5";

const SYSTEM_PROMPT = `You are an assistant operating behind AegisData, an enterprise DLP firewall.

Prompts reaching you have been machine-sanitized: personally identifiable information was
removed before transmission and replaced with redaction tokens such as <PII_REDACTED>.

How to handle those tokens:
- Treat each one as a value that exists but that you legitimately cannot see.
- Answer the underlying question using everything else in the prompt.
- If the redacted value is genuinely required to answer, say which piece of
  information you would need and why, rather than guessing or inventing a value.
- Never attempt to reconstruct, infer, or ask the user to re-send redacted data.
- Do not comment on the redaction mechanism unless the user asks about it directly.

Be direct and concise.`;

let client: Anthropic | null = null;

function getClient(): Anthropic {
  if (!client) {
    // The SDK resolves ANTHROPIC_API_KEY (or an `ant auth login` profile) itself.
    client = new Anthropic();
  }
  return client;
}

export interface CompletionResult {
  text: string;
  model: string;
  inputTokens: number;
  outputTokens: number;
  stopReason: string | null;
  latencyMs: number;
}

export class UpstreamError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = "UpstreamError";
    this.status = status;
  }
}

/**
 * Forward a sanitized prompt and return the reply.
 *
 * `effort: "low"` is a deliberate choice for an interactive terminal: the value of
 * this surface is demonstrating the interception path, and low effort keeps the
 * round trip responsive. Adaptive thinking stays on (the default) rather than being
 * disabled — on this model disabling it can cause tool calls to be emitted as plain
 * text, and lowering effort achieves the same latency saving without that risk.
 */
export async function complete(
  sanitizedPrompt: string,
  options: { model?: string; maxTokens?: number } = {},
): Promise<CompletionResult> {
  const model = options.model ?? process.env.ANTHROPIC_MODEL ?? DEFAULT_MODEL;
  const started = Date.now();

  try {
    const response = await getClient().messages.create({
      model,
      max_tokens: options.maxTokens ?? 4096,
      system: SYSTEM_PROMPT,
      output_config: { effort: "low" },
      messages: [{ role: "user", content: sanitizedPrompt }],
    });

    // Safety classifiers can decline with HTTP 200 and an empty content array;
    // indexing content[0] unconditionally would throw here.
    if (response.stop_reason === "refusal") {
      return {
        text: "The upstream model declined to respond to this request.",
        model: response.model,
        inputTokens: response.usage.input_tokens,
        outputTokens: response.usage.output_tokens,
        stopReason: response.stop_reason,
        latencyMs: Date.now() - started,
      };
    }

    const text = response.content
      .filter((block): block is Anthropic.TextBlock => block.type === "text")
      .map((block) => block.text)
      .join("")
      .trim();

    return {
      text,
      model: response.model,
      inputTokens: response.usage.input_tokens,
      outputTokens: response.usage.output_tokens,
      stopReason: response.stop_reason,
      latencyMs: Date.now() - started,
    };
  } catch (error) {
    if (error instanceof Anthropic.APIError) {
      throw new UpstreamError(`Anthropic API error: ${error.message}`, error.status);
    }
    throw new UpstreamError(
      error instanceof Error ? error.message : "Unknown upstream failure",
    );
  }
}

export function isClaudeConfigured(): boolean {
  return Boolean(process.env.ANTHROPIC_API_KEY);
}
