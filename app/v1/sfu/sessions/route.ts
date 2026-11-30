import { NextRequest } from "next/server";
import { NextResponse, fail, parseJson, prelude } from "@/lib/route-helpers";
import { createSfuSession } from "@/lib/sfu";
import { badRequest } from "@/lib/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/sfu/sessions {channelId} — create a Cloudflare SFU
// session bound to the caller's key + channel. The response is
// Cloudflare's ({sessionId, sessionDescription?}); the phone
// then publishes or pulls tracks through the tracks route.
export async function POST(req: NextRequest) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const body = parseJson(rawBody);
    const channelId = body.channelId;
    if (typeof channelId !== "string" || !channelId) {
      throw badRequest("bad_channel", "channelId is required.");
    }
    const payload = await createSfuSession(pubkey, channelId);
    return NextResponse.json(payload);
  } catch (err) {
    return fail(err);
  }
}
