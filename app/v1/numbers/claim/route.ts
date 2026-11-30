import { NextRequest } from "next/server";
import { NextResponse, fail, parseJson, prelude } from "@/lib/route-helpers";
import { claimNumber } from "@/lib/calls";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/numbers/claim — claim (or re-read) my 7-digit calling
// number. Signed + registered like every route; the number is
// derived from the caller's key (PROTOCOL.md §11).
export async function POST(req: NextRequest) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    parseJson(rawBody);
    const number = await claimNumber(pubkey);
    return NextResponse.json({ number, pubkey });
  } catch (err) {
    return fail(err);
  }
}
