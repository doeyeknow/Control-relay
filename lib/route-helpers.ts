import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema, query } from "@/lib/db";
import { isValidPubkey, requireRegistered, verifySignedRequest } from "@/lib/auth";
import { checkRateLimit } from "@/lib/ratelimit";
import { RelayError, badRequest } from "@/lib/http";
import { fail } from "@/lib/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/** Shared prelude for every authenticated /v1 route (all except
 *  device registration): DB present, schema ready, signature valid,
 *  device registered, per-key rate limit not exceeded. Returns the
 *  caller's pubkey and the raw body (routes parse JSON themselves so
 *  the exact hashed bytes are the bytes parsed). */
export async function prelude(
  req: NextRequest,
): Promise<{ pubkey: string; rawBody: string }> {
  if (!dbConfigured()) {
    throw new RelayError(503, "not_configured", "Relay database is not configured.");
  }
  await ensureSchema();
  const rawBody = await req.text();
  const pubkey = verifySignedRequest(req, rawBody);
  await requireRegistered(pubkey);
  if (!checkRateLimit(pubkey)) {
    throw new RelayError(429, "rate_limited", "Rate limit exceeded (600 requests/minute).");
  }
  return { pubkey, rawBody };
}

/**
 * CRON_SECRET guard, same pattern as POST /api/cron/purge: when
 * CRON_SECRET is set, the caller must present it as a Bearer token;
 * when unset the route still runs. Throws RelayError(401) on a
 * mismatch. Used by the dictionary queue read/ack routes, which the
 * merge job (not phones) calls.
 */
export function requireCronSecret(req: NextRequest): void {
  const secret = process.env.CRON_SECRET;
  if (secret) {
    const auth = req.headers.get("authorization") || "";
    if (auth !== `Bearer ${secret}`) {
      throw new RelayError(401, "unauthorized", "Bad or missing CRON_SECRET bearer token.");
    }
  }
}

export function parseJson(rawBody: string): Record<string, unknown> {
  if (!rawBody) return {};
  try {
    const parsed = JSON.parse(rawBody) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw badRequest("bad_json", "Request body must be a JSON object.");
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof RelayError) throw err;
    throw badRequest("bad_json", "Request body is not valid JSON.");
  }
}

export { NextResponse, query, isValidPubkey, fail };
