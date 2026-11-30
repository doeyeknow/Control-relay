// Request authentication: identity IS an Ed25519 keypair.
//
// Every request carries three headers:
//   x-relay-pubkey     base64url (no padding) of the raw 32-byte key
//   x-relay-timestamp  Unix time in milliseconds, decimal string
//   x-relay-signature  base64url (no padding) Ed25519 signature over
//                      "<METHOD>\n<PATH>\n<SHA256-HEX(body)>\n<TIMESTAMP>"
// PATH is the exact request path including the query string, exactly
// as requested (percent-encoding and all). Body is the raw request
// body (empty for GET). Timestamps more than 5 minutes from server
// time are rejected (replay guard). See PROTOCOL.md §3.

import { createHash, createPublicKey, verify as cryptoVerify } from "crypto";
import type { NextRequest } from "next/server";
import { query } from "./db";
import { RelayError } from "./http";

export const MAX_SKEW_MS = 5 * 60 * 1000;

/** Canonical pubkey check: base64url, decodes to exactly 32 bytes,
 *  and re-encodes to itself (no padding, no alternate spellings). */
export function isValidPubkey(pubkey: string): boolean {
  if (typeof pubkey !== "string" || pubkey.length !== 43) return false;
  try {
    const raw = Buffer.from(pubkey, "base64url");
    return raw.length === 32 && raw.toString("base64url") === pubkey;
  } catch {
    return false;
  }
}

export function signString(
  method: string,
  path: string,
  rawBody: string,
  timestamp: string,
): string {
  const bodyHash = createHash("sha256").update(rawBody, "utf8").digest("hex");
  return `${method}\n${path}\n${bodyHash}\n${timestamp}`;
}

/**
 * Verify the signature headers against the raw body. Returns the
 * caller's pubkey. Throws RelayError(401) on any failure. Does NOT
 * check that the device is registered — registration itself is a
 * signed call, so routes decide (see requireRegistered).
 */
export function verifySignedRequest(req: NextRequest, rawBody: string): string {
  const pubkey = req.headers.get("x-relay-pubkey") || "";
  const timestamp = req.headers.get("x-relay-timestamp") || "";
  const signature = req.headers.get("x-relay-signature") || "";
  if (!pubkey || !timestamp || !signature) {
    throw new RelayError(
      401,
      "unauthorized",
      "Missing signature headers (x-relay-pubkey, x-relay-timestamp, x-relay-signature).",
    );
  }
  if (!isValidPubkey(pubkey)) {
    throw new RelayError(401, "unauthorized", "Malformed public key.");
  }
  const ts = Number(timestamp);
  if (!Number.isInteger(ts) || String(ts) !== timestamp.trim()) {
    throw new RelayError(401, "unauthorized", "Malformed timestamp.");
  }
  if (Math.abs(Date.now() - ts) > MAX_SKEW_MS) {
    throw new RelayError(
      401,
      "stale_timestamp",
      "Timestamp is more than 5 minutes from server time.",
    );
  }
  let sig: Buffer;
  try {
    sig = Buffer.from(signature, "base64url");
  } catch {
    throw new RelayError(401, "unauthorized", "Malformed signature.");
  }
  if (sig.length !== 64 || sig.toString("base64url") !== signature) {
    throw new RelayError(401, "unauthorized", "Malformed signature.");
  }
  const url = new URL(req.url);
  const path = url.pathname + url.search;
  const payload = signString(req.method, path, rawBody, timestamp);
  let ok = false;
  try {
    const key = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: pubkey },
      format: "jwk",
    });
    ok = cryptoVerify(null, Buffer.from(payload, "utf8"), key, sig);
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new RelayError(401, "unauthorized", "Signature verification failed.");
  }
  return pubkey;
}

/** The device must have registered its public key first. */
export async function requireRegistered(pubkey: string): Promise<void> {
  const rows = await query<{ pubkey: string }>(
    `SELECT pubkey FROM devices WHERE pubkey = $1`,
    [pubkey],
  );
  if (rows.length === 0) {
    throw new RelayError(
      401,
      "unregistered_device",
      "This public key is not registered. POST /v1/devices first.",
    );
  }
}
