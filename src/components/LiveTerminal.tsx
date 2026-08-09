"use client";

/**
 * Tab 1 — Live Terminal.
 *
 * The point of this view is to make an invisible control visible: a CISO can type a
 * prompt containing real-looking PII and watch exactly which spans were caught and
 * exactly what left the perimeter. The two-pane "intercepted / transmitted" diff is
 * the demonstration — the chat reply is almost incidental.
 *
 * Highlighting is computed client-side from the finding offsets the API returns, so
 * the browser never needs a second copy of the detection logic.
 */
import { useMemo, useRef, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Send,
  Loader2,
  Terminal,
  ArrowRight,
  Sparkles,
  CircleAlert,
  Database,
  Cpu,
} from "lucide-react";
import type { Finding, ProxyResponse } from "@/types";
import { CATEGORY_LABELS, SEVERITY_COLOR } from "@/types";
import { Panel, RiskBadge, RiskMeter, SeverityDot, EmptyState } from "./ui";

/**
 * Demo payloads. Every value here is a documented test constant — Stripe's
 * 4242… card, the 555-01xx reserved phone range, example.com, and RFC 5737
 * documentation IP space — so the repo never ships anything resembling real PII.
 */
const SAMPLES: { label: string; prompt: string }[] = [
  {
    label: "Support ticket",
    prompt:
      "Draft a reply to this customer: Jane Doe, jane.doe@example.com, phone (555) 010-4477. " +
      "Her card ending 4242 4242 4242 4242 was declined twice and she is asking for a refund.",
  },
  {
    label: "HR onboarding",
    prompt:
      "Summarize this new-hire record for the benefits team: employee SSN 123-45-6789, " +
      "date of birth 04/17/1988, passport A12345678, personal email new.hire@example.com.",
  },
  {
    label: "Infra debugging",
    prompt:
      "Our deploy is failing. The service at 10.4.22.181 rejects calls using key " +
      "sk-ant-api03-EXAMPLE-KEY-DO-NOT-USE-000000000000 and returns 401. What should I check?",
  },
  {
    label: "Clean prompt",
    prompt: "Explain the difference between symmetric and asymmetric encryption in two paragraphs.",
  },
];

/** Render text with detected spans highlighted by severity. */
function HighlightedPrompt({ text, findings }: { text: string; findings: Finding[] }) {
  const segments = useMemo(() => {
    if (findings.length === 0) return [{ text, finding: null as Finding | null }];

    const ordered = [...findings].sort((a, b) => a.start - b.start);
    const out: { text: string; finding: Finding | null }[] = [];
    let cursor = 0;

    for (const f of ordered) {
      if (f.start > cursor) out.push({ text: text.slice(cursor, f.start), finding: null });
      out.push({ text: text.slice(f.start, f.end), finding: f });
      cursor = f.end;
    }
    if (cursor < text.length) out.push({ text: text.slice(cursor), finding: null });
    return out;
  }, [text, findings]);

  return (
    <p className="whitespace-pre-wrap break-words font-mono text-[12.5px] leading-relaxed text-fg-muted">
      {segments.map((seg, i) =>
        seg.finding ? (
          <mark
            key={i}
            className="rounded px-1 py-0.5 font-semibold"
            style={{
              background: `${SEVERITY_COLOR[seg.finding.severity]}22`,
              color: SEVERITY_COLOR[seg.finding.severity],
              boxShadow: `inset 0 0 0 1px ${SEVERITY_COLOR[seg.finding.severity]}55`,
            }}
            title={`${CATEGORY_LABELS[seg.finding.category]} · ${seg.finding.severity}`}
          >
            {seg.text}
          </mark>
        ) : (
          <span key={i}>{seg.text}</span>
        ),
      )}
    </p>
  );
}

/** Render the sanitized payload, emphasizing the redaction tokens. */
function SanitizedPrompt({ text }: { text: string }) {
  const parts = text.split(/(<[A-Z_]*REDACTED>)/g);
  return (
    <p className="whitespace-pre-wrap break-words font-mono text-[12.5px] leading-relaxed text-fg-muted">
      {parts.map((part, i) =>
        /^<[A-Z_]*REDACTED>$/.test(part) ? (
          <span
            key={i}
            className="rounded border border-safe/40 bg-safe/10 px-1 py-0.5 font-semibold text-safe"
          >
            {part}
          </span>
        ) : (
          <span key={i}>{part}</span>
        ),
      )}
    </p>
  );
}

function Chip({ icon, children }: { icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-edge bg-elevated px-2 py-1 font-mono text-[11px] text-fg-muted">
      {icon}
      {children}
    </span>
  );
}

const AUDIT_COPY: Record<string, string> = {
  queued: "Queued to Trigger.dev",
  direct: "Written to Supabase",
  skipped: "Not recorded — audit sink unconfigured",
  failed: "Audit write failed — see server logs",
};

export function LiveTerminal() {
  const [prompt, setPrompt] = useState("");
  const [result, setResult] = useState<ProxyResponse | null>(null);
  const [submitted, setSubmitted] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  async function submit() {
    const text = prompt.trim();
    if (!text || loading) return;

    setLoading(true);
    setError(null);
    setSubmitted(text);

    try {
      const res = await fetch("/api/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: text, actor: "console" }),
      });
      const data = (await res.json()) as ProxyResponse & { error?: string };

      if (data.error) {
        setError(data.error);
        setResult(null);
      } else {
        // Non-2xx responses (blocked / upstream error) still carry full scan
        // results — the interception happened and is worth showing.
        setResult(data);
        if (data.message && data.status !== "completed") setError(data.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,420px)]">
      {/* ---------------- Left: composer + interception ---------------- */}
      <div className="space-y-4">
        <Panel
          title="Prompt composer"
          subtitle="Submit a prompt to the DLP proxy"
          icon={<Terminal size={15} />}
        >
          <div className="space-y-3 p-4">
            <textarea
              ref={textareaRef}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") submit();
              }}
              placeholder="Type a prompt. Include an SSN, card number, email, or API key to watch the firewall catch it…"
              rows={5}
              className="w-full resize-y rounded-lg border border-edge bg-bg px-3 py-2.5 font-mono text-[12.5px] leading-relaxed text-fg outline-none transition placeholder:text-fg-subtle focus:border-accent/60 focus:ring-1 focus:ring-accent/30"
            />

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-fg-subtle">
                Samples
              </span>
              {SAMPLES.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => {
                    setPrompt(s.prompt);
                    textareaRef.current?.focus();
                  }}
                  className="rounded-md border border-edge bg-elevated px-2.5 py-1 text-[11px] text-fg-muted transition hover:border-accent/50 hover:text-fg"
                >
                  {s.label}
                </button>
              ))}
            </div>

            <div className="flex items-center justify-between gap-3 pt-1">
              <p className="text-[11px] text-fg-subtle">
                Sanitization runs before transmission. ⌘/Ctrl + Enter to send.
              </p>
              <button
                type="button"
                onClick={submit}
                disabled={loading || prompt.trim().length === 0}
                className="inline-flex items-center gap-2 rounded-lg bg-accent px-3.5 py-2 text-[12px] font-semibold text-white transition hover:bg-[var(--accent-dim)] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {loading ? (
                  <Loader2 size={14} className="animate-spin" />
                ) : (
                  <Send size={14} />
                )}
                {loading ? "Intercepting…" : "Send through firewall"}
              </button>
            </div>
          </div>
        </Panel>

        {error && (
          <div className="flex items-start gap-2.5 rounded-lg border border-critical/30 bg-critical/5 px-4 py-3 text-[12px] leading-relaxed text-critical">
            <CircleAlert size={15} className="mt-px shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {result && (
          <Panel
            title="Interception"
            subtitle={`Request ${result.requestId.slice(0, 8)}`}
            icon={
              result.clean ? (
                <ShieldCheck size={15} className="text-safe" />
              ) : (
                <ShieldAlert size={15} className="text-critical" />
              )
            }
            actions={<RiskBadge level={result.riskLevel} />}
          >
            <div className="grid gap-px bg-edge md:grid-cols-2">
              <div className="bg-panel p-4">
                <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-critical">
                  <ShieldAlert size={12} /> Intercepted (never transmitted)
                </p>
                <HighlightedPrompt text={submitted} findings={result.findings} />
              </div>
              <div className="bg-panel p-4">
                <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-safe">
                  <ArrowRight size={12} /> Transmitted to provider
                </p>
                <SanitizedPrompt text={result.sanitizedPrompt} />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-edge px-4 py-3">
              <Chip>{result.scanMs} ms scan</Chip>
              <Chip>
                {result.findings.length} finding{result.findings.length === 1 ? "" : "s"}
              </Chip>
              {result.model && <Chip icon={<Cpu size={11} />}>{result.model}</Chip>}
              {typeof result.upstreamLatencyMs === "number" && (
                <Chip>{result.upstreamLatencyMs} ms upstream</Chip>
              )}
              {typeof result.inputTokens === "number" && (
                <Chip>
                  {result.inputTokens} in / {result.outputTokens} out
                </Chip>
              )}
              <Chip icon={<Database size={11} />}>
                {AUDIT_COPY[result.audit] ?? result.audit}
              </Chip>
            </div>
          </Panel>
        )}

        {result?.response && (
          <Panel
            title="Model response"
            subtitle="Generated from the sanitized payload"
            icon={<Sparkles size={15} />}
          >
            <p className="whitespace-pre-wrap break-words px-4 py-4 text-[13px] leading-relaxed text-fg">
              {result.response}
            </p>
          </Panel>
        )}
      </div>

      {/* ---------------- Right: findings ---------------- */}
      <div className="space-y-4">
        <Panel title="Detected entities" icon={<ShieldAlert size={15} />}>
          {!result ? (
            <EmptyState
              icon={<ShieldCheck size={26} />}
              title="No traffic inspected yet"
              body="Send a prompt to see every entity the firewall detects, with severity, position, and a non-reversible fingerprint."
            />
          ) : result.findings.length === 0 ? (
            <div className="space-y-3 p-4">
              <RiskMeter score={result.riskScore} level={result.riskLevel} />
              <div className="flex items-center gap-2.5 rounded-lg border border-safe/30 bg-safe/5 px-3 py-3 text-[12px] text-safe">
                <ShieldCheck size={16} className="shrink-0" />
                <span>No sensitive data detected. Prompt forwarded unmodified.</span>
              </div>
            </div>
          ) : (
            <div className="space-y-3 p-4">
              <RiskMeter score={result.riskScore} level={result.riskLevel} />
              <ul className="space-y-2">
                {result.findings.map((f, i) => (
                  <li
                    key={`${f.fingerprint}-${i}`}
                    className="rounded-lg border border-edge bg-elevated px-3 py-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-2 text-[12px] font-medium text-fg">
                        <SeverityDot severity={f.severity} />
                        {CATEGORY_LABELS[f.category]}
                      </span>
                      <span
                        className="font-mono text-[10px] uppercase tracking-wider"
                        style={{ color: SEVERITY_COLOR[f.severity] }}
                      >
                        {f.severity}
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-fg-subtle">
                      <span>
                        offset {f.start}–{f.end}
                      </span>
                      <span>{f.length} chars</span>
                      <span title="Truncated SHA-256 of the value — correlates repeats without storing the value">
                        fp {f.fingerprint}
                      </span>
                      {f.meta?.network && f.meta.network !== "unknown" && (
                        <span>{f.meta.network}</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>

        <Panel title="How interception works" icon={<Terminal size={15} />}>
          <ol className="space-y-2.5 px-4 py-4 text-[12px] leading-relaxed text-fg-muted">
            {[
              "Prompt is scanned by regex + validators (Luhn, IBAN mod-97, SSA range rules).",
              "Overlapping matches are resolved — highest severity, then longest span, wins.",
              "Each detected span is replaced with a redaction token in a single rebuild pass.",
              "Only the sanitized payload is sent to the model provider.",
              "The original is AES-256-GCM encrypted and written to an append-only ledger.",
            ].map((step, i) => (
              <li key={i} className="flex gap-2.5">
                <span className="mt-px font-mono text-[11px] text-accent">
                  {String(i + 1).padStart(2, "0")}
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </Panel>
      </div>
    </div>
  );
}
