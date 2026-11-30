import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema, query } from "@/lib/db";
import { isValidPubkey, verifySignedRequest } from "@/lib/auth";
import { checkRateLimit } from "@/lib/ratelimit";
import { RelayError, badRequest, fail } from "@/lib/http";
import { parseJson } from "@/lib/route-helpers";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/devices — register a public key.
//
// The call is signed like every other request; because the body is
// {pubkey} and the signature header must verify against that same
// key, a valid call IS the proof of possession of the private key
// (over the standard request string, PROTOCOL.md §3). Idempotent:
// re-registering an existing key returns 200, a new key 201.
export async function POST(req: NextRequest) {
  try {
    if (!dbConfigured()) {
      throw new RelayError(503, "not_configured", "Relay database is not configured.");
    }
    await ensureSchema();
    const rawBody = await req.text();
    const caller = verifySignedRequest(req, rawBody);
    const body = parseJson(rawBody);
    const pubkey = body.pubkey;
    if (typeof pubkey !== "string" || !isValidPubkey(pubkey)) {
      throw badRequest(
        "invalid_pubkey",
        "Body must carry pubkey: base64url (no padding) of the raw 32-byte Ed25519 public key.",
      );
    }
    if (pubkey !== caller) {
      throw badRequest(
        "invalid_pubkey",
        "Body pubkey must equal the signing key in x-relay-pubkey — the signature is the proof of possession.",
      );
    }
    if (!checkRateLimit(pubkey)) {
      throw new RelayError(429, "rate_limited", "Rate limit exceeded (600 requests/minute).");
    }
    const rows = await query<{ pubkey: string }>(
      `INSERT INTO devices (pubkey) VALUES ($1)
       ON CONFLICT (pubkey) DO NOTHING RETURNING pubkey`,
      [pubkey],
    );
    const created = rows.length > 0;
    return NextResponse.json(
      { pubkey, registered: true, created },
      { status: created ? 201 : 200 },
    );
  } catch (err) {
    return fail(err);
  }
}
