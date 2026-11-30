import { NextRequest } from "next/server";
import { NextResponse, fail, parseJson, prelude } from "@/lib/route-helpers";
import { deleteSfuSession, requireOwnSession, sfuFetch } from "@/lib/sfu";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// PUT /v1/sfu/sessions/{id}/renegotiate — answer a pull offer
// from Cloudflare for a session the caller owns.
// DELETE /v1/sfu/sessions/{id} — forget the session and its
// publisher announcements (Cloudflare expires it on its own).
export async function PUT(
  req: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> },
) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const { sessionId } = await params;
    await requireOwnSession(sessionId, pubkey);
    const body = parseJson(rawBody);
    const payload = await sfuFetch(
      `/sessions/${encodeURIComponent(sessionId)}/renegotiate`,
      "PUT",
      body,
    );
    return NextResponse.json(payload);
  } catch (err) {
    return fail(err);
  }
}

export async function DELETE(
  req: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> },
) {
  try {
    const { pubkey } = await prelude(req);
    const { sessionId } = await params;
    await deleteSfuSession(sessionId, pubkey);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return fail(err);
  }
}
