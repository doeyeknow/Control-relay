import { NextRequest } from "next/server";
import { NextResponse, fail, parseJson, prelude } from "@/lib/route-helpers";
import { requireOwnSession, sfuFetch } from "@/lib/sfu";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/sfu/sessions/{id}/tracks — proxy Cloudflare
// tracks/new for a session the caller owns. Body passes
// through ({sessionDescription?, tracks:[...]}): publish with
// a local offer, or pull by naming a publisher session/track.
export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> },
) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const { sessionId } = await params;
    await requireOwnSession(sessionId, pubkey);
    const body = parseJson(rawBody);
    const payload = await sfuFetch(
      `/sessions/${encodeURIComponent(sessionId)}/tracks/new`,
      "POST",
      body,
    );
    return NextResponse.json(payload);
  } catch (err) {
    return fail(err);
  }
}
