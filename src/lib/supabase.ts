/**
 * Supabase access.
 *
 * Every table has RLS enabled with zero policies, so the anon key can read nothing.
 * All access runs through the service role from server-side code only — this module
 * must never be imported into a client component.
 */
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { PiiCategory } from "./dlp/detectors";
import type { RiskLevel } from "./dlp/sanitize";

export interface AuditEventRow {
  id: string;
  created_at: string;
  request_id: string;
  actor: string;
  /** AES-256-GCM envelope — see lib/crypto.ts. Never returned to the browser. */
  original_prompt_encrypted: string;
  encryption_key_id: string;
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

/** Fields the dashboard is allowed to read. Excludes the encrypted original by design. */
export const LEDGER_COLUMNS =
  "id, created_at, request_id, actor, sanitized_prompt, flagged_categories, finding_count, risk_score, risk_level, llm_response, model, input_tokens, output_tokens, scan_ms, upstream_latency_ms, status, error_message";

let cached: SupabaseClient | null = null;

export function db(): SupabaseClient {
  if (cached) return cached;

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) {
    throw new Error(
      "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set for audit logging",
    );
  }

  cached = createClient(url, key, { auth: { persistSession: false } });
  return cached;
}

export function isSupabaseConfigured(): boolean {
  return Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
}
