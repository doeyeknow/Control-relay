import { NextRequest } from "next/server";
import { NextResponse, fail, isValidPubkey, parseJson, prelude } from "@/lib/route-helpers";
import { postSignal } from "@/lib/calls";
import { badRequest } from "@/lib/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/calls/signal {callId, to, kind, payload} — send one
// WebRTC signaling envelope to another key. Offers expire in 60s
// (ring timeout); other kinds in 120s. Payload is opaque.
export async function POST(req: NextRequest) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const body = parseJson(rawBody);
    const to = body.to;
    if (typeof to !== "string" || !isValidPubkey(to)) {
      throw badRequest("invalid_recipient", "Body must carry to: a valid public key.");
    }
    const seq = await postSignal(
      pubkey,
      String(body.callId || ""),
      to,
      String(body.kind || ""),
      typeof body.payload === "string" ? body.payload : "",
    );
    return NextResponse.json({ seq });
  } catch (err) {
    return fail(err);
  }
}
