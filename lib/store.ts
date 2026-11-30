// Channel + message storage. Channels are created implicitly: the
// first signed member-add or post by a registered key creates the
// channel row and records that key as creator (and, for private
// channels, as its first member).

import { createHash } from "crypto";
import { query } from "./db";
import { RelayError } from "./http";

export interface ChannelRow {
  id: string;
  creator: string;
  open: boolean;
  created_at: string;
}

const CHANNEL_ID_RE = /^[A-Za-z0-9:_-]{1,128}$/;
const CHANNEL_PREFIXES = ["open:", "priv:", "chat:", "dm:"];

/** Open channels are public by design: the id prefix decides, so a
 *  channel can never be created "accidentally private" or the reverse. */
export function isOpenChannelId(id: string): boolean {
  return id.startsWith("open:");
}

export function validateChannelId(id: string): void {
  if (
    !CHANNEL_ID_RE.test(id) ||
    !CHANNEL_PREFIXES.some((p) => id.startsWith(p))
  ) {
    throw new RelayError(
      400,
      "invalid_channel_id",
      "Channel id must start with open:, priv:, chat: or dm: and use only [A-Za-z0-9:_-]. See PROTOCOL.md §5.",
    );
  }
  if (id.startsWith("open:")) {
    const n = Number(id.slice("open:".length));
    if (!Number.isInteger(n) || n < 1 || n > 50 || id !== `open:${n}`) {
      throw new RelayError(
        400,
        "invalid_channel_id",
        "Open walkie channels are open:<n> with n in 1..50.",
      );
    }
  }
}

export async function getChannel(id: string): Promise<ChannelRow | null> {
  const rows = await query<ChannelRow>(`SELECT * FROM channels WHERE id = $1`, [
    id,
  ]);
  return rows[0] ?? null;
}

/** Create the channel if absent; returns the row either way. If the
 *  channel is private, the creator is recorded as its first member. */
export async function ensureChannel(
  id: string,
  creator: string,
): Promise<ChannelRow> {
  const open = isOpenChannelId(id);
  const rows = await query<ChannelRow>(
    `INSERT INTO channels (id, creator, open) VALUES ($1, $2, $3)
     ON CONFLICT (id) DO NOTHING RETURNING *`,
    [id, creator, open],
  );
  if (rows[0]) {
    if (!open) await addMember(id, creator, creator);
    return rows[0];
  }
  const existing = await getChannel(id);
  if (!existing) throw new RelayError(503, "unavailable", "Channel vanished.");
  return existing;
}

export async function isMember(
  channelId: string,
  pubkey: string,
): Promise<boolean> {
  const rows = await query<{ pubkey: string }>(
    `SELECT pubkey FROM members WHERE channel_id = $1 AND pubkey = $2`,
    [channelId, pubkey],
  );
  return rows.length > 0;
}

/** Idempotent. Returns true when a row was actually added. */
export async function addMember(
  channelId: string,
  pubkey: string,
  addedBy: string,
): Promise<boolean> {
  const rows = await query<{ pubkey: string }>(
    `INSERT INTO members (channel_id, pubkey, added_by) VALUES ($1, $2, $3)
     ON CONFLICT (channel_id, pubkey) DO NOTHING RETURNING pubkey`,
    [channelId, pubkey, addedBy],
  );
  return rows.length > 0;
}

/** Private-channel gate shared by post + pull. */
export async function requireMembership(
  channel: ChannelRow,
  pubkey: string,
): Promise<void> {
  if (channel.open) return;
  if (!(await isMember(channel.id, pubkey))) {
    throw new RelayError(
      403,
      "not_a_member",
      "Only channel members may post to or read this channel.",
    );
  }
}

export interface ChannelSummary {
  id: string;
  open: boolean;
  creator: string;
  createdAt: string;
  memberCount: number;
  lastSeq: number;
}

export async function listChannelsFor(pubkey: string): Promise<ChannelSummary[]> {
  const rows = await query<{
    id: string;
    open: boolean;
    creator: string;
    created_at: string;
    member_count: string;
    last_seq: number | null;
  }>(
    `SELECT c.id, c.open, c.creator, c.created_at,
            (SELECT count(*) FROM members m2 WHERE m2.channel_id = c.id) AS member_count,
            (SELECT max(seq) FROM messages WHERE channel_id = c.id) AS last_seq
     FROM channels c
     JOIN members m ON m.channel_id = c.id AND m.pubkey = $1
     ORDER BY c.created_at ASC`,
    [pubkey],
  );
  return rows.map((r) => ({
    id: r.id,
    open: r.open,
    creator: r.creator,
    createdAt: r.created_at,
    memberCount: Number(r.member_count),
    lastSeq: r.last_seq ?? 0,
  }));
}

export interface StoredMessage {
  seq: number;
  sender: string;
  clientMsgId: string;
  ciphertext: string; // base64
  createdAt: string;
}

/** Idempotent on (channel, sender, clientMsgId): a retry returns the
 *  original seq with duplicate:true and stores nothing new. */
export async function postMessage(
  channelId: string,
  sender: string,
  clientMsgId: string,
  ciphertext: Buffer,
): Promise<{ seq: number; duplicate: boolean }> {
  const rows = await query<{ seq: number }>(
    `INSERT INTO messages (channel_id, sender, client_msg_id, ciphertext)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (channel_id, sender, client_msg_id) DO NOTHING
     RETURNING seq`,
    [channelId, sender, clientMsgId, ciphertext],
  );
  if (rows[0]) return { seq: rows[0].seq, duplicate: false };
  const existing = await query<{ seq: number }>(
    `SELECT seq FROM messages
     WHERE channel_id = $1 AND sender = $2 AND client_msg_id = $3`,
    [channelId, sender, clientMsgId],
  );
  if (!existing[0]) throw new RelayError(503, "unavailable", "Message vanished.");
  return { seq: existing[0].seq, duplicate: true };
}

export async function getMessages(
  channelId: string,
  after: number,
  limit: number,
): Promise<StoredMessage[]> {
  const rows = await query<{
    seq: number;
    sender: string;
    client_msg_id: string;
    ciphertext: Buffer;
    created_at: string;
  }>(
    `SELECT seq, sender, client_msg_id, ciphertext, created_at FROM messages
     WHERE channel_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3`,
    [channelId, after, limit],
  );
  return rows.map((r) => ({
    seq: r.seq,
    sender: r.sender,
    clientMsgId: r.client_msg_id,
    ciphertext: Buffer.from(r.ciphertext).toString("base64"),
    createdAt: r.created_at,
  }));
}

/** Messages expire after 30 days. Channels and memberships stay, so a
 *  quiet channel keeps its member list; only the blobs go. */
export async function purgeExpiredMessages(): Promise<number> {
  const rows = await query<{ n: string }>(
    `WITH gone AS (
       DELETE FROM messages WHERE created_at < now() - interval '30 days'
       RETURNING 1
     ) SELECT count(*)::text AS n FROM gone`,
  );
  return Number(rows[0]?.n ?? 0);
}

// ---------------------------------------------------------------------------
// Dictionary proposals (v1.30): the write-back queue. Launchers submit
// words they learned on-device; a merge job reads the queue, appends
// new words to the shared dictionary file on GitHub, and acks them.
// The queue holds words + counts only — never who proposed what.
// ---------------------------------------------------------------------------

// A proposal word: 2..30 chars, lowercase a-z, with at most one
// apostrophe strictly inside the word (the contraction shape:
// don't, i'm, o'clock). Anything else is refused whole-batch.
const PROPOSAL_WORD_RE = /^[a-z]+(?:'[a-z]+)?$/;

export function isValidProposalWord(word: unknown): word is string {
  return (
    typeof word === "string" &&
    word.length >= 2 &&
    word.length <= 30 &&
    PROPOSAL_WORD_RE.test(word)
  );
}

/** Dedupe a request's words, preserving first-seen order. */
export function dedupeWords(words: string[]): string[] {
  return [...new Set(words)];
}

/**
 * Record a batch of proposals from one key. Every word bumps
 * seen_count; source_count bumps only when this key proposes the
 * word for the first time (tracked via the key-hash table, never a
 * pubkey). A merged word keeps merged_at set — re-proposals count
 * but never resurrect it into the queue. Returns the number of
 * words recorded (== words.length).
 */
export async function submitProposals(
  pubkey: string,
  words: string[],
): Promise<number> {
  const keyHash = createHash("sha256").update(pubkey, "utf8").digest("hex");
  for (const word of words) {
    // Word row first (the sources table FKs to it): a fresh row
    // starts at seen_count 1; a repeat bumps it. merged_at is
    // never touched here, so merged words stay merged.
    await query(
      `INSERT INTO dict_proposals (word) VALUES ($1)
       ON CONFLICT (word) DO UPDATE SET
         seen_count = dict_proposals.seen_count + 1`,
      [word],
    );
    const src = await query<{ word: string }>(
      `INSERT INTO dict_proposal_sources (word, key_hash)
       VALUES ($1, $2) ON CONFLICT (word, key_hash) DO NOTHING
       RETURNING word`,
      [word, keyHash],
    );
    if (src.length > 0) {
      await query(
        `UPDATE dict_proposals SET source_count = source_count + 1
         WHERE word = $1`,
        [word],
      );
    }
  }
  return words.length;
}

export interface QueuedProposal {
  word: string;
  firstSeen: string;
  seenCount: number;
  sourceCount: number;
}

/** Unmerged words, oldest first (the merge order). Capped — the
 *  merge job drains the queue faster than phones fill it. */
export async function listUnmergedProposals(
  limit = 10000,
): Promise<QueuedProposal[]> {
  const rows = await query<{
    word: string;
    first_seen: string;
    seen_count: number;
    source_count: number;
  }>(
    `SELECT word, first_seen, seen_count, source_count
     FROM dict_proposals WHERE merged_at IS NULL
     ORDER BY first_seen ASC, word ASC LIMIT $1`,
    [limit],
  );
  return rows.map((r) => ({
    word: r.word,
    firstSeen: r.first_seen,
    seenCount: r.seen_count,
    sourceCount: r.source_count,
  }));
}

/** Mark words merged. Unknown words are ignored (idempotent). */
export async function ackProposals(words: string[]): Promise<number> {
  if (words.length === 0) return 0;
  const rows = await query<{ n: string }>(
    `WITH done AS (
       UPDATE dict_proposals SET merged_at = now()
       WHERE word = ANY($1::text[]) AND merged_at IS NULL
       RETURNING 1
     ) SELECT count(*)::text AS n FROM done`,
    [words],
  );
  return Number(rows[0]?.n ?? 0);
}
