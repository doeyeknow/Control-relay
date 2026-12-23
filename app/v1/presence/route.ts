import { NextRequest, NextResponse } from "next/server";
import { fail, parseJson, prelude } from "@/lib/route-helpers";
import { query } from "@/lib/db";
import { RelayError } from "@/lib/http";
import { ensureChannel, requireMembership, validateChannelId } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Presence keyed by (pubkey, channel_id): one row per channel, so
// tuned + subscribed/background channels never collapse.
async function ensurePresenceTable() {
  await query(`CREATE TABLE IF NOT EXISTS presence (
    pubkey TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    state TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (pubkey, channel_id)
  )`);
  await query(`CREATE INDEX IF NOT EXISTS presence_channel_idx ON presence (channel_id, updated_at)`);
}

export async function POST(req: NextRequest) {
  try {
    const { pubkey, rawBody } = await prelude(req);
    const body = parseJson(rawBody);
    const channelId = String(body.channelId || "");
    const state = String(body.state || "");
    const label = String(body.label || "").slice(0, 80);
    validateChannelId(channelId);
    if (state !== "tuned" && state !== "background") throw new RelayError(400, "invalid_state", "state must be tuned or background");
    const channel = await ensureChannel(channelId, pubkey);
    await requireMembership(channel, pubkey);
    await ensurePresenceTable();
    await query(`INSERT INTO presence (pubkey, channel_id, state, label, updated_at) VALUES ($1,$2,$3,$4,now())
      ON CONFLICT (pubkey, channel_id) DO UPDATE SET state=EXCLUDED.state, label=EXCLUDED.label, updated_at=now()`,
      [pubkey, channelId, state, label]);
    return NextResponse.json({ ok: true });
  } catch (err) { return fail(err); }
}

export async function GET(req: NextRequest) {
  try {
    const { pubkey } = await prelude(req);
    const channels = (new URL(req.url).searchParams.get("channels") || "").split(",").filter(Boolean).slice(0, 64);
    for (const id of channels) {
      validateChannelId(id);
      const ch = await ensureChannel(id, pubkey);
      await requireMembership(ch, pubkey);
    }
    await ensurePresenceTable();
    const rows = channels.length ? await query<{channel_id:string;pubkey:string;state:string;label:string}>(
      `SELECT channel_id, pubkey, state, label FROM presence WHERE channel_id = ANY($1::text[]) AND updated_at > now() - interval '150 seconds' ORDER BY channel_id, state, pubkey`,
      [channels]) : [];
    // Client (RelayCore.getPresenceBulk) parses per channel:
    // { channelId, tuned: int, background: int, users: [{pubkey,state,label}] }
    const byChannel: Record<string, {channelId:string;tuned:number;background:number;users:{pubkey:string;state:string;label:string}[]}> = {};
    for (const id of channels) byChannel[id] = { channelId: id, tuned: 0, background: 0, users: [] };
    for (const r of rows) {
      const entry = byChannel[r.channel_id];
      if (!entry) continue;
      entry.users.push({ pubkey: r.pubkey, state: r.state, label: r.label });
      if (r.state === "tuned") entry.tuned++;
      else if (r.state === "background") entry.background++;
    }
    return NextResponse.json({ channels: Object.values(byChannel) });
  } catch (err) { return fail(err); }
}
