import { NextRequest } from "next/server";
import { NextResponse, fail, prelude } from "@/lib/route-helpers";
import { DEFAULT_STUN, cloudflareIceServers, turnCredentials } from "@/lib/calls";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/turn-credentials — ICE servers for a call or tunnel
// session. STUN is always returned. TURN entries come from
// Cloudflare Realtime when CF_TURN_KEY_ID + CF_TURN_API_TOKEN
// are configured, else from a self-hosted coturn when TURN_URLS
// + TURN_SECRET are set; otherwise configured:false says so
// plainly (the relay itself never carries media or tunnel data).
export async function GET(req: NextRequest) {
  try {
    const { pubkey } = await prelude(req);
    const iceServers: Record<string, unknown>[] = [{ urls: DEFAULT_STUN }];
    const cf = await cloudflareIceServers();
    if (cf) {
      iceServers.push(...cf.servers);
      return NextResponse.json({
        configured: true,
        iceServers,
        ttlSeconds: cf.ttlSeconds,
      });
    }
    const turn = turnCredentials(pubkey);
    if (turn) {
      iceServers.push({
        urls: turn.urls,
        username: turn.username,
        credential: turn.credential,
      });
    }
    return NextResponse.json({
      configured: Boolean(turn),
      iceServers,
      ttlSeconds: turn ? turn.ttlSeconds : 0,
    });
  } catch (err) {
    return fail(err);
  }
}
