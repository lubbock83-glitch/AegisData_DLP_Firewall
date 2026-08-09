/**
 * Client-safe shared types.
 *
 * Deliberately separate from `lib/dlp/*` and `lib/crypto`: those import `node:crypto`,
 * and importing them from a client component would drag Node built-ins into the
 * browser bundle. Components import shapes from here; only server code imports the
 * implementation.
 */

export type Severity = "critical" | "high" | "medium" | "low";
export type RiskLevel = "none" | "low" | "medium" | "high" | "critical";

export type PiiCategory =
  | "SSN"
  | "CREDIT_CARD"
  | "EMAIL"
  | "PHONE"
  | "IP_ADDRESS"
  | "API_KEY"
  | "IBAN"
  | "DATE_OF_BIRTH"
  | "US_PASSPORT";

export interface Finding {
  category: PiiCategory;
  label: string;
  severity: Severity;
  start: number;
  end: number;
  length: number;
  fingerprint: string;
  meta?: Record<string, string>;
}

export type AuditMode = "queued" | "direct" | "skipped" | "failed";

export type ProxyStatus =
  | "completed"
  | "blocked"
  | "upstream_error"
  | "not_configured";

export interface ProxyResponse {
  requestId: string;
  sanitizedPrompt: string;
  findings: Finding[];
  categories: PiiCategory[];
  riskScore: number;
  riskLevel: RiskLevel;
  clean: boolean;
  scanMs: number;
  status: ProxyStatus;
  response: string | null;
  model?: string;
  inputTokens?: number;
  outputTokens?: number;
  upstreamLatencyMs?: number;
  audit: AuditMode;
  message?: string;
}

export interface LedgerEvent {
  id: string;
  created_at: string;
  request_id: string;
  actor: string;
  sanitized_prompt: string;
  flagged_categories: PiiCategory[];
  finding_count: number;
  risk_score: number;
  risk_level: RiskLevel;
  llm_response: string | null;
  model: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  scan_ms: number | null;
  upstream_latency_ms: number | null;
  status: "completed" | "upstream_error" | "blocked";
  error_message: string | null;
}

export interface AnalyticsSummary {
  total_prompts: number;
  prompts_with_pii: number;
  pii_items_prevented: number;
  avg_risk_score: number;
  avg_scan_ms: number;
  avg_upstream_ms: number;
  total_input_tokens: number;
  total_output_tokens: number;
  by_risk_level: Record<string, number>;
  by_category: Record<string, number>;
  by_status: Record<string, number>;
  daily: { day: string; prompts: number; findings: number }[];
}

export const CATEGORY_LABELS: Record<PiiCategory, string> = {
  SSN: "Social Security Number",
  CREDIT_CARD: "Payment Card",
  EMAIL: "Email Address",
  PHONE: "Phone Number",
  IP_ADDRESS: "IP Address",
  API_KEY: "API Credential",
  IBAN: "Bank Account (IBAN)",
  DATE_OF_BIRTH: "Date of Birth",
  US_PASSPORT: "Passport Number",
};

export const RISK_COLOR: Record<RiskLevel, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  none: "var(--sev-none)",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
};
