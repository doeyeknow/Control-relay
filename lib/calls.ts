// Calling numbers + WebRTC signaling (v1.88).
//
// Number derivation: SHA-256 of the raw public key bytes, first 4
// bytes as an unsigned int, mapped into 1000000..9999999. On
// collision with a different key, probe +1 (wrapping) until a free
// number is found. Deterministic per key, first-come per number;
// re-claiming returns the existing number.

import { createHash, createHmac } from "crypto";
import { query } from "./db";
import { RelayError, badRequest } from "./http";

export const SIGNAL_KINDS = ["offer", "answer", "ice", "decline", "end"] as const;
export type SignalKind = (typeof SIGNAL_KINDS)[number];

const OFFER_TTL_MS = 60_000; // ring expiry
const SIGNAL_TTL_MS = 120_000;
const MAX_PAYLOAD_CHARS = 64 * 1024;

export function deriveNumber(pubkey: string): string {
  const raw = Buffer.from(pubkey, "base64url");
  const h = createHash("sha256").update(raw).digest();
  const n = h.readUInt32BE(0) % 9_000_000;
  return String(1_000_000 + n);
}

export async function claimNumber(pubkey: string): Promise<string> {
  const existing = await query<{ number: string }>(
    `SELECT number FROM numbers WHERE pubkey = $1`,
    [pubkey],
  );
  if (existing.length > 0) return existing[0].number;
  let candidate = Number(deriveNumber(pubkey));
  for (let i = 0; i < 9_000_000; i++) {
    const number = String(candidate);
    const rows = await query<{ number: string }>(
      `INSERT INTO numbers (number, pubkey) VALUES ($1, $2)
       ON CONFLICT DO NOTHING RETURNING number`,
      [number, pubkey],
    );
    if (rows.length > 0) return number;
    // Someone else holds it (or we raced ourselves); check ours.
    const mine = await query<{ number: string }>(
      `SELECT number FROM numbers WHERE pubkey = $1`,
      [pubkey],
    );
    if (mine.length > 0) return mine[0].number;
    candidate = candidate >= 9_999_999 ? 1_000_000 : candidate + 1;
  }
  throw new RelayError(503, "unavailable", "No calling numbers available.");
}

export async function lookupNumber(number: string): Promise<string | null> {
  if (!/^[1-9][0-9]{6}$/.test(number)) {
    throw badRequest("invalid_number", "Number must be 7 digits, first digit non-zero.");
  }
  const rows = await query<{ pubkey: string }>(
    `SELECT pubkey FROM numbers WHERE number = $1`,
    [number],
  );
  return rows.length > 0 ? rows[0].pubkey : null;
}

export async function postSignal(
  sender: string,
  callId: string,
  recipient: string,
  kind: string,
  payload: string,
): Promise<number> {
  if (typeof callId !== "string" || callId.length < 8 || callId.length > 64) {
    throw badRequest("invalid_call", "callId must be 8-64 characters.");
  }
  if (!SIGNAL_KINDS.includes(kind as SignalKind)) {
    throw badRequest("invalid_kind", "kind must be offer, answer, ice, decline, or end.");
  }
  if (typeof payload !== "string" || payload.length > MAX_PAYLOAD_CHARS) {
    throw badRequest("invalid_payload", "payload must be a string of at most 64K characters.");
  }
  const reg = await query<{ pubkey: string }>(
    `SELECT pubkey FROM devices WHERE pubkey = $1`,
    [recipient],
  );
  if (reg.length === 0) {
    throw new RelayError(404, "unknown_recipient", "Recipient key is not registered.");
  }
  const ttl = kind === "offer" ? OFFER_TTL_MS : SIGNAL_TTL_MS;
  const rows = await query<{ seq: number }>(
    `INSERT INTO call_signals (call_id, sender, recipient, kind, payload, expires_at)
     VALUES ($1, $2, $3, $4, $5, now() + ($6 || ' milliseconds')::interval)
     RETURNING seq`,
    [callId, sender, recipient, kind, payload, String(ttl)],
  );
  return rows[0].seq;
}

export interface SignalRow {
  seq: number;
  callId: string;
  sender: string;
  kind: string;
  payload: string;
  createdAt: string;
}

export async function inboxSignals(recipient: string, since: number): Promise<SignalRow[]> {
  const rows = await query<{
    seq: number;
    call_id: string;
    sender: string;
    kind: string;
    payload: string;
    created_at: string;
  }>(
    `SELECT seq, call_id, sender, kind, payload, created_at FROM call_signals
     WHERE recipient = $1 AND seq > $2 AND expires_at > now()
     ORDER BY seq ASC LIMIT 100`,
    [recipient, since],
  );
  return rows.map((r) => ({
    seq: r.seq,
    callId: r.call_id,
    sender: r.sender,
    kind: r.kind,
    payload: r.payload,
    createdAt: r.created_at,
  }));
}

/** Time-limited TURN credentials (coturn REST scheme): username is
 *  "<expiry-unix>:<label>", credential is base64(HMAC-SHA1(secret,
 *  username)). Returns null when TURN is not configured. */
export function turnCredentials(pubkey: string): {
  urls: string[];
  username: string;
  credential: string;
  ttlSeconds: number;
} | null {
  const urlsRaw = process.env.TURN_URLS || "";
  const secret = process.env.TURN_SECRET || "";
  if (!urlsRaw || !secret) return null;
  const urls = urlsRaw.split(",").map((u) => u.trim()).filter(Boolean);
  if (urls.length === 0) return null;
  const ttlSeconds = 3600;
  const expiry = Math.floor(Date.now() / 1000) + ttlSeconds;
  const label = createHash("sha256").update(pubkey).digest("hex").slice(0, 16);
  const username = `${expiry}:${label}`;
  const credential = createHmac("sha1", secret).update(username).digest("base64");
  return { urls, username, credential, ttlSeconds };
}

export const DEFAULT_STUN = ["stun:stun.l.google.com:19302"];

/** Cloudflare Realtime TURN (Adam's pick 2026-11-30, replacing
 *  the self-hosted forwarder plan): when CF_TURN_KEY_ID and
 *  CF_TURN_API_TOKEN are set, mint short-lived ICE servers from
 *  Cloudflare. The long-lived API token never leaves the relay;
 *  clients only receive expiring credentials. Returns null when
 *  unconfigured or when Cloudflare refuses, so callers fall back
 *  to STUN-only honestly. */
export async function cloudflareIceServers(): Promise<{
  servers: Record<string, unknown>[];
  ttlSeconds: number;
} | null> {
  const keyId = process.env.CF_TURN_KEY_ID || "";
  const token = process.env.CF_TURN_API_TOKEN || "";
  if (!keyId || !token) return null;
  const ttlSeconds = 3600;
  try {
    const res = await fetch(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ttl: ttlSeconds }),
      },
    );
    if (!res.ok) return null;
    const payload = (await res.json()) as { iceServers?: unknown };
    const servers = normalizeIceServers(payload.iceServers);
    return servers.length > 0 ? { servers, ttlSeconds } : null;
  } catch {
    return null;
  }
}

/** Cloudflare returns iceServers as an array (newer) or a single
 *  object (older). Normalize to an array of plain entries. */
export function normalizeIceServers(raw: unknown): Record<string, unknown>[] {
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  const out: Record<string, unknown>[] = [];
  for (const entry of list) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    if (!e.urls) continue;
    const clean: Record<string, unknown> = { urls: e.urls };
    if (typeof e.username === "string") clean.username = e.username;
    if (typeof e.credential === "string") clean.credential = e.credential;
    out.push(clean);
  }
  return out;
}
