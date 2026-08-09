"use client";

/**
 * Tab 2 — Audit Ledger.
 *
 * A compliance surface, so it optimizes for defensibility over prettiness: every
 * row is one intercepted request, the filters mirror the questions an auditor
 * actually asks ("show me every prompt that leaked a card"), and the expanded row
 * shows exactly what was transmitted.
 *
 * Note what is absent: the original prompt. It exists in the ledger as AES-256-GCM
 * ciphertext and the API never selects that column, so this view is structurally
 * incapable of displaying the sensitive data it is auditing.
 */
import { Fragment, useCallback, useEffect, useState } from "react";
import {
  ScrollText,
  RefreshCw,
  Filter,
  ChevronDown,
  ChevronRight,
  Lock,
  Database,
  CircleAlert,
} from "lucide-react";
import type { LedgerEvent, PiiCategory, RiskLevel } from "@/types";
import { CATEGORY_LABELS } from "@/types";
import { Panel, RiskBadge, EmptyState, SetupNotice } from "./ui";

const RISK_FILTERS: (RiskLevel | "all")[] = ["all", "critical", "high", "medium", "low", "none"];
const PAGE_SIZE = 25;

const STATUS_STYLE: Record<string, string> = {
  completed: "text-safe border-safe/30 bg-safe/10",
  blocked: "text-critical border-critical/30 bg-critical/10",
  upstream_error: "text-high border-high/30 bg-high/10",
};

function formatTimestamp(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function AuditLedger() {
  const [events, setEvents] = useState<LedgerEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [risk, setRisk] = useState<RiskLevel | "all">("all");
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [configured, setConfigured] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        limit: String(PAGE_SIZE),
        offset: String(offset),
        risk,
        flaggedOnly: String(flaggedOnly),
      });
      const res = await fetch(`/api/ledger?${params}`);
      const data = await res.json();

      setConfigured(data.configured !== false);
      if (data.error) setError(data.error);
      setEvents(data.events ?? []);
      setTotal(data.total ?? 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load ledger");
    } finally {
      setLoading(false);
    }
  }, [offset, risk, flaggedOnly]);

  useEffect(() => {
    void load();
  }, [load]);

  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-4">
      {!configured && (
        <SetupNotice>
          <strong className="font-semibold">Audit sink not configured.</strong> Set{" "}
          <code className="font-mono">SUPABASE_URL</code> and{" "}
          <code className="font-mono">SUPABASE_SERVICE_ROLE_KEY</code>, then apply{" "}
          <code className="font-mono">supabase/migrations/0001_audit_ledger.sql</code>. The
          proxy still sanitizes and forwards prompts — it just isn&apos;t recording them.
        </SetupNotice>
      )}

      <Panel
        title="Audit ledger"
        subtitle={`${total} intercepted request${total === 1 ? "" : "s"} · append-only`}
        icon={<ScrollText size={15} />}
        actions={
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-edge bg-elevated px-2.5 py-1.5 text-[11px] text-fg-muted transition hover:border-accent/50 hover:text-fg"
          >
            <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
            Refresh
          </button>
        }
      >
        {/* Filters */}
        <div className="flex flex-wrap items-center gap-3 border-b border-edge px-4 py-3">
          <span className="inline-flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-fg-subtle">
            <Filter size={12} /> Risk
          </span>
          <div className="flex flex-wrap gap-1.5">
            {RISK_FILTERS.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => {
                  setRisk(r);
                  setOffset(0);
                }}
                className={`rounded-md border px-2.5 py-1 text-[11px] capitalize transition ${
                  risk === r
                    ? "border-accent/60 bg-accent/10 text-accent"
                    : "border-edge bg-elevated text-fg-muted hover:text-fg"
                }`}
              >
                {r}
              </button>
            ))}
          </div>
          <label className="ml-auto inline-flex cursor-pointer items-center gap-2 text-[11px] text-fg-muted">
            <input
              type="checkbox"
              checked={flaggedOnly}
              onChange={(e) => {
                setFlaggedOnly(e.target.checked);
                setOffset(0);
              }}
              className="size-3.5 accent-[var(--accent)]"
            />
            Flagged only
          </label>
        </div>

        {error && (
          <div className="flex items-start gap-2 border-b border-edge px-4 py-3 text-[12px] text-critical">
            <CircleAlert size={14} className="mt-px shrink-0" />
            {error}
          </div>
        )}

        {events.length === 0 && !loading ? (
          <EmptyState
            icon={<Database size={26} />}
            title="No records match"
            body={
              configured
                ? "Send a prompt from the Live Terminal to generate the first audit record, or relax the filters above."
                : "Configure Supabase to begin recording intercepted requests."
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-left">
              <thead>
                <tr className="border-b border-edge text-[10.5px] uppercase tracking-wider text-fg-subtle">
                  <th className="w-8 px-4 py-2.5" />
                  <th className="px-3 py-2.5 font-medium">Timestamp</th>
                  <th className="px-3 py-2.5 font-medium">Risk</th>
                  <th className="px-3 py-2.5 font-medium">Categories</th>
                  <th className="px-3 py-2.5 text-right font-medium">Findings</th>
                  <th className="px-3 py-2.5 text-right font-medium">Score</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 font-medium">Actor</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => {
                  const open = expanded === e.id;
                  return (
                    <Fragment key={e.id}>
                      <tr
                        onClick={() => setExpanded(open ? null : e.id)}
                        className="cursor-pointer border-b border-edge/60 text-[12px] transition hover:bg-elevated/60"
                      >
                        <td className="px-4 py-2.5 text-fg-subtle">
                          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-fg-muted">
                          {formatTimestamp(e.created_at)}
                        </td>
                        <td className="px-3 py-2.5">
                          <RiskBadge level={e.risk_level} compact />
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="flex flex-wrap gap-1">
                            {e.flagged_categories.length === 0 ? (
                              <span className="text-fg-subtle">—</span>
                            ) : (
                              e.flagged_categories.slice(0, 3).map((c) => (
                                <span
                                  key={c}
                                  className="rounded border border-edge bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-fg-muted"
                                  title={CATEGORY_LABELS[c as PiiCategory] ?? c}
                                >
                                  {c}
                                </span>
                              ))
                            )}
                            {e.flagged_categories.length > 3 && (
                              <span className="text-[10px] text-fg-subtle">
                                +{e.flagged_categories.length - 3}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-fg">
                          {e.finding_count}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-fg-muted">
                          {e.risk_score}
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                              STATUS_STYLE[e.status] ?? "border-edge text-fg-muted"
                            }`}
                          >
                            {e.status}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-fg-muted">{e.actor}</td>
                      </tr>

                      {open && (
                        <tr className="border-b border-edge bg-bg/60">
                          <td colSpan={8} className="px-4 py-4">
                            <div className="grid gap-4 md:grid-cols-2">
                              <div>
                                <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-fg-subtle">
                                  Sanitized payload (as transmitted)
                                </p>
                                <p className="whitespace-pre-wrap break-words rounded-lg border border-edge bg-panel p-3 font-mono text-[11.5px] leading-relaxed text-fg-muted">
                                  {e.sanitized_prompt}
                                </p>
                              </div>
                              <div>
                                <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-fg-subtle">
                                  Model response
                                </p>
                                <p className="whitespace-pre-wrap break-words rounded-lg border border-edge bg-panel p-3 text-[11.5px] leading-relaxed text-fg-muted">
                                  {e.llm_response ?? e.error_message ?? "—"}
                                </p>
                              </div>
                            </div>

                            <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-fg-subtle">
                              <span className="inline-flex items-center gap-1.5 rounded border border-edge bg-elevated px-2 py-1 text-fg-muted">
                                <Lock size={10} /> original: AES-256-GCM, not retrievable here
                              </span>
                              <span>request {e.request_id.slice(0, 8)}</span>
                              {e.model && <span>{e.model}</span>}
                              {e.scan_ms !== null && <span>{e.scan_ms} ms scan</span>}
                              {e.upstream_latency_ms !== null && (
                                <span>{e.upstream_latency_ms} ms upstream</span>
                              )}
                              {e.input_tokens !== null && (
                                <span>
                                  {e.input_tokens} in / {e.output_tokens} out
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {total > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-edge px-4 py-3 text-[11.5px] text-fg-muted">
            <span className="font-mono">
              Page {page} of {pages}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="rounded-md border border-edge bg-elevated px-2.5 py-1 transition hover:text-fg disabled:opacity-35"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="rounded-md border border-edge bg-elevated px-2.5 py-1 transition hover:text-fg disabled:opacity-35"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
