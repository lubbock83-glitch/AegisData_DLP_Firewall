"use client";

/**
 * Tab 3 — Analytics.
 *
 * Answers the four questions an executive actually asks about a control: how much
 * traffic is it seeing, how often does it fire, what is it catching, and what is it
 * costing me in latency. Everything here is aggregated in Postgres (see
 * `analytics_summary` in the migration), so the payload stays constant-size as the
 * ledger grows.
 *
 * Charts are hand-rolled SVG/CSS rather than a charting dependency — at this
 * fidelity a library would add ~100KB to the bundle to draw eleven rectangles.
 */
import { useCallback, useEffect, useState } from "react";
import {
  BarChart3,
  ShieldCheck,
  Activity,
  Gauge,
  RefreshCw,
  TrendingUp,
  CircleAlert,
  Coins,
} from "lucide-react";
import type { AnalyticsSummary, PiiCategory, RiskLevel } from "@/types";
import { CATEGORY_LABELS, RISK_COLOR } from "@/types";
import { Panel, StatTile, BarRow, EmptyState, SetupNotice } from "./ui";

const WINDOWS = [
  { label: "24h", hours: 24 },
  { label: "7d", hours: 168 },
  { label: "30d", hours: 720 },
  { label: "All", hours: 24 * 365 },
];

const RISK_ORDER: RiskLevel[] = ["critical", "high", "medium", "low", "none"];

function pct(part: number, whole: number): string {
  if (whole === 0) return "0%";
  return `${Math.round((part / whole) * 100)}%`;
}

/** Compact sparkline-style column chart of daily volume. */
function DailyChart({ daily }: { daily: AnalyticsSummary["daily"] }) {
  if (daily.length === 0) {
    return (
      <p className="px-4 py-8 text-center text-[12px] text-fg-subtle">
        No activity in this window.
      </p>
    );
  }

  const max = Math.max(...daily.map((d) => d.prompts), 1);

  return (
    <div className="px-4 py-4">
      <div className="flex h-32 items-end gap-1.5">
        {daily.map((d) => {
          const h = (d.prompts / max) * 100;
          const flaggedH = d.prompts > 0 ? (d.findings / max) * 100 : 0;
          return (
            <div
              key={d.day}
              className="group relative flex flex-1 flex-col justify-end"
              title={`${d.day}: ${d.prompts} prompts, ${d.findings} findings`}
            >
              <div
                className="w-full rounded-t bg-accent/25 transition group-hover:bg-accent/40"
                style={{ height: `${Math.max(h, 2)}%` }}
              />
              <div
                className="absolute bottom-0 w-full rounded-t bg-critical/60"
                style={{ height: `${Math.min(flaggedH, 100)}%` }}
              />
            </div>
          );
        })}
      </div>
      <div className="mt-3 flex items-center gap-4 text-[10.5px] text-fg-subtle">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rounded-sm bg-accent/40" /> Prompts
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rounded-sm bg-critical/60" /> PII findings
        </span>
        <span className="ml-auto font-mono">
          {daily[0]?.day} → {daily[daily.length - 1]?.day}
        </span>
      </div>
    </div>
  );
}

export function Analytics() {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [hours, setHours] = useState(168);
  const [configured, setConfigured] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/analytics?hours=${hours}`);
      const data = await res.json();
      setConfigured(data.configured !== false);
      if (data.error) setError(data.error);
      setSummary(data.summary ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analytics");
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    void load();
  }, [load]);

  const totals = summary?.total_prompts ?? 0;
  const flagged = summary?.prompts_with_pii ?? 0;
  const prevented = summary?.pii_items_prevented ?? 0;

  const categoryEntries = Object.entries(summary?.by_category ?? {}).sort(
    (a, b) => b[1] - a[1],
  );
  const maxCategory = Math.max(...categoryEntries.map(([, n]) => n), 1);

  return (
    <div className="space-y-4">
      {!configured && (
        <SetupNotice>
          <strong className="font-semibold">Analytics unavailable.</strong> Metrics are
          computed from the Supabase audit ledger. Configure Supabase and apply the
          migration to populate this view.
        </SetupNotice>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-critical/30 bg-critical/5 px-4 py-3 text-[12px] text-critical">
          <CircleAlert size={14} className="mt-px shrink-0" />
          {error}
        </div>
      )}

      {/* Window selector */}
      <div className="flex items-center justify-between gap-3">
        <div className="flex gap-1.5">
          {WINDOWS.map((w) => (
            <button
              key={w.hours}
              type="button"
              onClick={() => setHours(w.hours)}
              className={`rounded-md border px-3 py-1.5 text-[11.5px] transition ${
                hours === w.hours
                  ? "border-accent/60 bg-accent/10 text-accent"
                  : "border-edge bg-elevated text-fg-muted hover:text-fg"
              }`}
            >
              {w.label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-md border border-edge bg-elevated px-2.5 py-1.5 text-[11px] text-fg-muted transition hover:border-accent/50 hover:text-fg"
        >
          <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
          Refresh
        </button>
      </div>

      {/* Headline metrics */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="Total prompts"
          value={totals.toLocaleString()}
          hint="Requests through the proxy"
          icon={<Activity size={15} />}
        />
        <StatTile
          label="PII prevented"
          value={prevented.toLocaleString()}
          hint={`Across ${flagged.toLocaleString()} flagged prompts`}
          icon={<ShieldCheck size={15} />}
          accent="var(--sev-none)"
        />
        <StatTile
          label="Interception rate"
          value={pct(flagged, totals)}
          hint="Prompts containing sensitive data"
          icon={<TrendingUp size={15} />}
          accent={flagged > 0 ? "var(--sev-high)" : undefined}
        />
        <StatTile
          label="Avg risk score"
          value={summary?.avg_risk_score ?? 0}
          hint="0–100, severity weighted"
          icon={<Gauge size={15} />}
          accent={
            (summary?.avg_risk_score ?? 0) >= 40 ? "var(--sev-critical)" : undefined
          }
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Risk categorization */}
        <Panel
          title="Risk categorization"
          subtitle="Distribution of prompts by assessed risk"
          icon={<BarChart3 size={15} />}
        >
          {totals === 0 ? (
            <EmptyState
              icon={<BarChart3 size={26} />}
              title="No data in this window"
              body="Send prompts through the Live Terminal to populate risk distribution."
            />
          ) : (
            <div className="space-y-3 px-4 py-4">
              {RISK_ORDER.map((level) => (
                <BarRow
                  key={level}
                  label={level.charAt(0).toUpperCase() + level.slice(1)}
                  value={summary?.by_risk_level?.[level] ?? 0}
                  max={totals}
                  color={RISK_COLOR[level]}
                />
              ))}
            </div>
          )}
        </Panel>

        {/* Category breakdown */}
        <Panel
          title="Detected entity types"
          subtitle="What the firewall is actually catching"
          icon={<ShieldCheck size={15} />}
        >
          {categoryEntries.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck size={26} />}
              title="Nothing detected yet"
              body="No sensitive entities have been intercepted in this time window."
            />
          ) : (
            <div className="space-y-3 px-4 py-4">
              {categoryEntries.map(([cat, count]) => (
                <BarRow
                  key={cat}
                  label={CATEGORY_LABELS[cat as PiiCategory] ?? cat}
                  value={count}
                  max={maxCategory}
                  color="var(--accent)"
                />
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Volume over time */}
      <Panel
        title="Traffic volume"
        subtitle="Daily prompts and PII findings"
        icon={<TrendingUp size={15} />}
      >
        <DailyChart daily={summary?.daily ?? []} />
      </Panel>

      {/* Operational cost of the control */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="Avg scan time"
          value={`${summary?.avg_scan_ms ?? 0} ms`}
          hint="DLP overhead per prompt"
          icon={<Gauge size={15} />}
        />
        <StatTile
          label="Avg upstream latency"
          value={`${summary?.avg_upstream_ms ?? 0} ms`}
          hint="Model provider round trip"
          icon={<Activity size={15} />}
        />
        <StatTile
          label="Input tokens"
          value={(summary?.total_input_tokens ?? 0).toLocaleString()}
          hint="Billed to the provider"
          icon={<Coins size={15} />}
        />
        <StatTile
          label="Output tokens"
          value={(summary?.total_output_tokens ?? 0).toLocaleString()}
          hint="Billed to the provider"
          icon={<Coins size={15} />}
        />
      </div>
    </div>
  );
}
