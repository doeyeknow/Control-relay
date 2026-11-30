import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { fail } from "@/lib/route-helpers";
import { PROVIDERS, Provider, addKey, aikeysConfigured } from "@/lib/aikeys";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/aikeys — contribute a provider API key to the
// shared pool. Returns an id + one-time revoke token.
export async function POST(req: NextRequest) {
  try {
    if (!dbConfigured() || !aikeysConfigured()) {
      throw new RelayError(503, "not_configured", "Key pool is not configured.");
    }
    await ensureSchema();
    const body = await req.json().catch(() => null);
    const provider = String(body?.provider || "");
    const key = String(body?.key || "").trim();
    if (!(PROVIDERS as readonly string[]).includes(provider)) {
      throw new RelayError(400, "bad_provider", "Unknown provider.");
    }
    if (key.length < 20 || key.length > 512 || /\s/.test(key)) {
      throw new RelayError(400, "bad_key", "That does not look like an API key.");
    }
    const r = await addKey(provider as Provider, key);
    return NextResponse.json(r);
  } catch (err) { return fail(err); }
}
