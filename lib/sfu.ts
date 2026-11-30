import { query } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { ensureChannel, requireMembership } from "@/lib/store";

/** Cloudflare Realtime SFU brokering (Adam, 2026-11-30: use the
 *  SFU for calls and walkies). The App Secret stays on the
 *  relay; phones make signed requests and the relay proxies
 *  session/track calls to Cloudflare. Media never passes
 *  through the relay — phones exchange it with the SFU over
 *  WebRTC (with TURN from /v1/turn-credentials when NAT needs
 *  it). Walkie channels map to SFU tracks: a talker publishes
 *  an audio track, listeners pull it. */

export function sfuConfigured(): boolean {
  return Boolean(process.env.CF_SFU_APP_ID && process.env.CF_SFU_APP_SECRET);
}

function sfuBase(): string {
  return `https://rtc.live.cloudflare.com/v1/apps/${encodeURIComponent(
    process.env.CF_SFU_APP_ID || "",
  )}`;
}

export async function sfuFetch(
  path: string,
  method: string,
  body?: unknown,
): Promise<Record<string, unknown>> {
  if (!sfuConfigured()) {
    throw new RelayError(503, "not_configured", "SFU is not configured on the relay.");
  }
  const res = await fetch(sfuBase() + path, {
    method,
    headers: {
      Authorization: `Bearer ${process.env.CF_SFU_APP_SECRET}`,
      "Content-Type": "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new RelayError(502, "sfu_upstream", `Cloudflare SFU refused (${res.status}).`);
  }
  return payload;
}

/** Channel gate shared by every SFU route: the channel must
 *  exist (created on first use, like message post) and private
 *  channels require membership. */
export async function requireChannelAccess(
  channelId: string,
  pubkey: string,
): Promise<void> {
  const channel = await ensureChannel(channelId, pubkey);
  await requireMembership(channel, pubkey);
}

export async function createSfuSession(
  pubkey: string,
  channelId: string,
): Promise<Record<string, unknown>> {
  await requireChannelAccess(channelId, pubkey);
  const payload = await sfuFetch("/sessions/new", "POST");
  const sessionId = payload.sessionId;
  if (typeof sessionId !== "string" || !sessionId) {
    throw new RelayError(502, "sfu_upstream", "Cloudflare SFU returned no sessionId.");
  }
  await query(
    `INSERT INTO sfu_sessions (session_id, pubkey, channel_id)
     VALUES ($1, $2, $3) ON CONFLICT (session_id) DO NOTHING`,
    [sessionId, pubkey, channelId],
  );
  return payload;
}

export async function requireOwnSession(
  sessionId: string,
  pubkey: string,
): Promise<{ channelId: string }> {
  const rows = await query<{ channel_id: string }>(
    `SELECT channel_id FROM sfu_sessions WHERE session_id = $1 AND pubkey = $2`,
    [sessionId, pubkey],
  );
  if (rows.length === 0) {
    throw new RelayError(403, "not_your_session", "That SFU session is not yours.");
  }
  return { channelId: rows[0].channel_id };
}

export async function registerPublisher(
  pubkey: string,
  channelId: string,
  sessionId: string,
  trackName: string,
): Promise<void> {
  const own = await requireOwnSession(sessionId, pubkey);
  if (own.channelId !== channelId) {
    throw new RelayError(403, "channel_mismatch", "Session belongs to another channel.");
  }
  await query(
    `INSERT INTO sfu_publishers (channel_id, pubkey, session_id, track_name, updated_at)
     VALUES ($1, $2, $3, $4, now())
     ON CONFLICT (channel_id, pubkey, track_name)
     DO UPDATE SET session_id = EXCLUDED.session_id, updated_at = now()`,
    [channelId, pubkey, sessionId, trackName],
  );
}

export interface SfuPublisher {
  pubkey: string;
  sessionId: string;
  trackName: string;
}

/** Live publishers on a channel (announced within 90 seconds). */
export async function listPublishers(
  pubkey: string,
  channelId: string,
): Promise<SfuPublisher[]> {
  await requireChannelAccess(channelId, pubkey);
  const rows = await query<{
    pubkey: string;
    session_id: string;
    track_name: string;
  }>(
    `SELECT pubkey, session_id, track_name FROM sfu_publishers
     WHERE channel_id = $1 AND updated_at > now() - interval '90 seconds'
     ORDER BY updated_at DESC`,
    [channelId],
  );
  return rows.map((r) => ({
    pubkey: r.pubkey,
    sessionId: r.session_id,
    trackName: r.track_name,
  }));
}

export async function deleteSfuSession(
  sessionId: string,
  pubkey: string,
): Promise<void> {
  await requireOwnSession(sessionId, pubkey);
  await query(`DELETE FROM sfu_publishers WHERE session_id = $1`, [sessionId]);
  await query(`DELETE FROM sfu_sessions WHERE session_id = $1`, [sessionId]);
}
