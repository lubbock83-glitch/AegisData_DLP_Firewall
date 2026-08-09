/**
 * GET /api/analytics — aggregate metrics for the Analytics tab.
 *
 * Delegates to the `analytics_summary` SQL function rather than pulling rows into
 * JS and reducing them here. The payload stays constant-size as the ledger grows
 * from a thousand rows to a million.
 */
import { NextResponse } from "next/server";
import { db, isSupabaseConfigured } from "@/lib/supabase";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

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

export async function GET(request: Request) {
  if (!isSupabaseConfigured()) {
    return NextResponse.json({ configured: false, summary: null });
  }

  const url = new URL(request.url);
  const windowHours = Math.min(
    Math.max(Number(url.searchParams.get("hours") ?? 168), 1),
    24 * 365,
  );

  const { data, error } = await db().rpc("analytics_summary", {
    window_hours: windowHours,
  });

  if (error) {
    return NextResponse.json(
      { configured: true, error: error.message, summary: null },
      { status: 500 },
    );
  }

  return NextResponse.json({ configured: true, windowHours, summary: data });
}
