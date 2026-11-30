import { NextRequest } from "next/server";
import { NextResponse, fail, parseJson, prelude } from "@/lib/route-helpers";
import { listPublishers, registerPublisher } from "@/lib/sfu";
import { badRequest } from "@/lib/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/sfu/publishers {channelId, sessionId, trackName} —
// announce a live track listeners may pull (re-post to keep it
// fresh; announcements expire after 90 seconds).
// GET /v1/sfu/publishers?channelId=... — live publishers on a
// channel the caller may access.
export async function POST(req: NextRequest) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const body = parseJson(rawBody);
    const { channelId, sessionId, trackName } = body;
    if (
      typeof channelId !== "string" || !channelId ||
      typeof sessionId !== "string" || !sessionId ||
      typeof trackName !== "string" || !trackName
    ) {
      throw badRequest("bad_publisher", "channelId, sessionId and trackName are required.");
    }
    await registerPublisher(pubkey, channelId, sessionId, trackName);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return fail(err);
  }
}

export async function GET(req: NextRequest) {
  try {
    const { pubkey } = await prelude(req);
    const channelId = req.nextUrl.searchParams.get("channelId") || "";
    if (!channelId) throw badRequest("bad_channel", "channelId is required.");
    const publishers = await listPublishers(pubkey, channelId);
    return NextResponse.json({ publishers });
  } catch (err) {
    return fail(err);
  }
}
