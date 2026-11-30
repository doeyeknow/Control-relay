import { NextRequest } from "next/server";
import { NextResponse, fail, prelude } from "@/lib/route-helpers";
import { inboxSignals } from "@/lib/calls";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/calls/inbox?since=<seq> — unexpired signals addressed to
// me after the given sequence. Clients poll this while listening.
export async function GET(req: NextRequest) {
  try {
    const { pubkey } = await prelude(req);
    const sinceRaw = new URL(req.url).searchParams.get("since") || "0";
    const since = Number(sinceRaw);
    const signals = await inboxSignals(pubkey, Number.isFinite(since) ? since : 0);
    return NextResponse.json({ signals });
  } catch (err) {
    return fail(err);
  }
}
