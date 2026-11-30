import { NextRequest } from "next/server";
import { NextResponse, fail, prelude } from "@/lib/route-helpers";
import { lookupNumber } from "@/lib/calls";
import { RelayError } from "@/lib/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// GET /v1/numbers/lookup?number=1234567 — resolve a calling number
// to its public key. Returns the public key only.
export async function GET(req: NextRequest) {
  try {
    await prelude(req);
    const number = new URL(req.url).searchParams.get("number") || "";
    const pubkey = await lookupNumber(number);
    if (!pubkey) {
      throw new RelayError(404, "unknown_number", "No device holds that number.");
    }
    return NextResponse.json({ number, pubkey });
  } catch (err) {
    return fail(err);
  }
}
