import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { fail } from "@/lib/route-helpers";
import { builderAuthorized, reportKey } from "@/lib/aikeys";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/aikeys/report — builder reports key success/failure;
// three failures disable a key so rotation skips it.
export async function POST(req: NextRequest) {
  try {
    if (!builderAuthorized(req)) throw new RelayError(401, "unauthorized", "Builder secret required.");
    if (!dbConfigured()) throw new RelayError(503, "not_configured", "Relay database is not configured.");
    await ensureSchema();
    const body = await req.json().catch(() => null);
    await reportKey(String(body?.id || ""), Boolean(body?.ok));
    return NextResponse.json({ ok: true });
  } catch (err) { return fail(err); }
}
