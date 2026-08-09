/**
 * GET /api/ledger — paginated audit history for the Audit Ledger tab.
 *
 * Selects an explicit column list (LEDGER_COLUMNS) rather than `*`. The encrypted
 * original prompt is deliberately not in that list: there is no product reason for
 * the browser to hold ciphertext, and `select("*")` would start shipping it the
 * moment someone adds a column.
 */
import { NextResponse } from "next/server";
import { db, isSupabaseConfigured, LEDGER_COLUMNS } from "@/lib/supabase";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  if (!isSupabaseConfigured()) {
    return NextResponse.json({ configured: false, events: [], total: 0 });
  }

  const url = new URL(request.url);
  const limit = Math.min(Number(url.searchParams.get("limit") ?? 50), 200);
  const offset = Math.max(Number(url.searchParams.get("offset") ?? 0), 0);
  const riskLevel = url.searchParams.get("risk");
  const category = url.searchParams.get("category");
  const flaggedOnly = url.searchParams.get("flaggedOnly") === "true";

  let query = db()
    .from("audit_events")
    .select(LEDGER_COLUMNS, { count: "exact" })
    .order("created_at", { ascending: false })
    .range(offset, offset + limit - 1);

  if (riskLevel && riskLevel !== "all") query = query.eq("risk_level", riskLevel);
  if (category && category !== "all") query = query.contains("flagged_categories", [category]);
  if (flaggedOnly) query = query.gt("finding_count", 0);

  const { data, error, count } = await query;

  if (error) {
    return NextResponse.json(
      { configured: true, error: error.message, events: [], total: 0 },
      { status: 500 },
    );
  }

  return NextResponse.json({
    configured: true,
    events: data ?? [],
    total: count ?? 0,
    limit,
    offset,
  });
}
