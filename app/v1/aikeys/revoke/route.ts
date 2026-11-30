import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { fail } from "@/lib/route-helpers";
import { revokeKey } from "@/lib/aikeys";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/aikeys/revoke — contributor revokes with their token.
export async function POST(req: NextRequest) {
  try {
    if (!dbConfigured()) throw new RelayError(503, "not_configured", "Relay database is not configured.");
    await ensureSchema();
    const body = await req.json().catch(() => null);
    const ok = await revokeKey(String(body?.id || ""), String(body?.revokeToken || ""));
    if (!ok) throw new RelayError(404, "not_found", "Key not found or token mismatch.");
    return NextResponse.json({ ok: true });
  } catch (err) { return fail(err); }
}
