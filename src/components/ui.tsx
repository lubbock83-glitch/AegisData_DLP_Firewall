/**
 * Shared presentational primitives.
 *
 * One severity ramp, defined once in globals.css and consumed here, so a "critical"
 * badge in the terminal is the exact same red as a "critical" row in the ledger and
 * the critical slice of the risk chart. Inconsistent severity color across views is
 * the fastest way to make a security dashboard untrustworthy.
 */
import type { ReactNode } from "react";
import type { RiskLevel, Severity } from "@/types";
import { RISK_COLOR, SEVERITY_COLOR } from "@/types";

export function Panel({
  title,
  subtitle,
  icon,
  actions,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  icon?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl border border-edge bg-panel/80 backdrop-blur-sm ${className}`}
    >
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-edge px-4 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            {icon && <span className="text-fg-subtle shrink-0">{icon}</span>}
            <div className="min-w-0">
              {title && (
                <h2 className="text-[13px] font-semibold tracking-wide text-fg truncate">
                  {title}
                </h2>
              )}
              {subtitle && (
                <p className="text-[11px] text-fg-subtle truncate">{subtitle}</p>
              )}
            </div>
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function RiskBadge({ level, compact = false }: { level: RiskLevel; compact?: boolean }) {
  const color = RISK_COLOR[level];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-semibold uppercase tracking-wider ${
        compact ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-1 text-[11px]"
      }`}
      style={{ color, borderColor: `${color}44`, background: `${color}14` }}
    >
      <span className="size-1.5 rounded-full" style={{ background: color }} />
      {level}
    </span>
  );
}

export function SeverityDot({ severity }: { severity: Severity }) {
  return (
    <span
      className="size-2 rounded-full shrink-0"
      style={{ background: SEVERITY_COLOR[severity] }}
      aria-hidden
    />
  );
}

export function StatTile({
  label,
  value,
  hint,
  icon,
  accent,
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon?: ReactNode;
  accent?: string;
}) {
  return (
    <div className="rounded-xl border border-edge bg-panel/80 p-4">
      <div className="flex items-start justify-between gap-2">
        <p className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
          {label}
        </p>
        {icon && (
          <span style={{ color: accent ?? "var(--fg-subtle)" }} className="shrink-0">
            {icon}
          </span>
        )}
      </div>
      <p
        className="mt-2 font-mono text-2xl font-semibold tabular-nums"
        style={{ color: accent ?? "var(--fg)" }}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-[11px] text-fg-subtle">{hint}</p>}
    </div>
  );
}

/** Horizontal 0-100 risk meter. */
export function RiskMeter({ score, level }: { score: number; level: RiskLevel }) {
  const color = RISK_COLOR[level];
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between">
        <span className="text-[11px] uppercase tracking-wider text-fg-subtle">
          Risk score
        </span>
        <span className="font-mono text-sm font-semibold tabular-nums" style={{ color }}>
          {score}
          <span className="text-fg-subtle">/100</span>
        </span>
      </div>
      <div
        className="h-1.5 w-full overflow-hidden rounded-full bg-elevated"
        role="meter"
        aria-valuenow={score}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Prompt risk score"
      >
        <div
          className="h-full rounded-full transition-[width] duration-500"
          style={{ width: `${Math.max(score, 2)}%`, background: color }}
        />
      </div>
    </div>
  );
}

/** Proportional horizontal bar used by the category and risk breakdowns. */
export function BarRow({
  label,
  value,
  max,
  color,
}: {
  label: string;
  value: number;
  max: number;
  color: string;
}) {
  const pct = max > 0 ? (value / max) * 100 : 0;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
      <div className="min-w-0">
        <div className="mb-1 flex items-baseline justify-between gap-2">
          <span className="truncate text-[12px] text-fg-muted">{label}</span>
        </div>
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-elevated">
          <div
            className="h-full rounded-full transition-[width] duration-500"
            style={{ width: `${Math.max(pct, 1.5)}%`, background: color }}
          />
        </div>
      </div>
      <span className="font-mono text-[13px] tabular-nums text-fg">{value}</span>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  body,
}: {
  icon: ReactNode;
  title: string;
  body: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-16 text-center">
      <span className="text-fg-subtle">{icon}</span>
      <p className="text-sm font-medium text-fg-muted">{title}</p>
      <p className="max-w-md text-[12px] leading-relaxed text-fg-subtle">{body}</p>
    </div>
  );
}

/** Amber notice used when a dependency (Supabase, key) is not configured. */
export function SetupNotice({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-lg border border-high/30 bg-high/5 px-4 py-3 text-[12px] leading-relaxed text-high">
      {children}
    </div>
  );
}
