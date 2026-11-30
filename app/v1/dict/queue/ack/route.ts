import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError, badRequest } from "@/lib/http";
import { fail, parseJson, requireCronSecret } from "@/lib/route-helpers";
import { ackProposals } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/dict/queue/ack — mark queue words merged. Called by the
// merge job AFTER a verified push to GitHub, never before.
// CRON_SECRET-guarded like GET /v1/dict/queue. Body:
// {"words": ["quokka", ...]}. Unknown words are ignored, so the call
// is idempotent. See PROTOCOL.md §7.6.
export async function POST(req: NextRequest) {
  try {
    requireCronSecret(req);
    if (!dbConfigured()) {
      throw new RelayError(503, "not_configured", "Relay database is not configured.");
    }
    await ensureSchema();
    const rawBody = await req.text();
    const body = parseJson(rawBody);
    const words = body.words;
    if (
      !Array.isArray(words) ||
      words.some((w) => typeof w !== "string")
    ) {
      throw badRequest("bad_request", "Body must carry words: an array of strings.");
    }
    const acked = await ackProposals(words);
    return NextResponse.json({ ok: true, acked });
  } catch (err) {
    return fail(err);
  }
}
