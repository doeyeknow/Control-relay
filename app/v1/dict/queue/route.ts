import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { fail, requireCronSecret } from "@/lib/route-helpers";
import { listUnmergedProposals } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/dict/queue — read the unmerged proposal queue. Called by
// the merge job, NOT by phones: guarded by CRON_SECRET (same pattern
// as /api/cron/purge), not by a signed request. Returns unmerged
// words oldest-first with their counts; the merge job appends them
// to the shared dictionary file in this order and acks them.
// See PROTOCOL.md §7.6.
export async function GET(req: NextRequest) {
  try {
    requireCronSecret(req);
    if (!dbConfigured()) {
      throw new RelayError(503, "not_configured", "Relay database is not configured.");
    }
    await ensureSchema();
    const words = await listUnmergedProposals();
    return NextResponse.json({ words, count: words.length });
  } catch (err) {
    return fail(err);
  }
}
