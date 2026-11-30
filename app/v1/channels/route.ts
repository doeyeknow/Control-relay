import { NextRequest, NextResponse } from "next/server";
import { fail, prelude } from "@/lib/route-helpers";
import { listChannelsFor } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/channels — every channel the signed caller belongs to:
// private/chat/dm channels they are a member of, plus open channels
// they have posted to (posting joins an open channel's member list
// for exactly this listing; reading one does not).
export async function GET(req: NextRequest) {
  try {
    const { pubkey } = await prelude(req);
    const channels = await listChannelsFor(pubkey);
    return NextResponse.json({ channels });
  } catch (err) {
    return fail(err);
  }
}
