import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { fail } from "@/lib/route-helpers";
import { builderAuthorized, poolKeys } from "@/lib/aikeys";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/aikeys/pool — builder only (bearer secret).
export async function GET(req: NextRequest) {
  try {
    if (!builderAuthorized(req)) throw new RelayError(401, "unauthorized", "Builder secret required.");
    if (!dbConfigured()) throw new RelayError(503, "not_configured", "Relay database is not configured.");
    await ensureSchema();
    return NextResponse.json({ keys: await poolKeys() });
  } catch (err) { return fail(err); }
}
