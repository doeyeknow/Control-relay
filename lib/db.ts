// Postgres access for Control Relay.
// Mirrors legal-app/lib/db.ts: lazy pool, graceful degradation when
// no connection string is set (dbConfigured() false → APIs report
// 503 not_configured), schema created idempotently at first use.

import { Pool, types } from "pg";

// BIGINT (message seq) must come back as a JS number, not a string.
types.setTypeParser(20, (v: string) => Number(v));

declare global {
  // eslint-disable-next-line no-var
  var __relayPool: Pool | undefined;
  // eslint-disable-next-line no-var
  var __relaySchemaReady: Promise<void> | undefined;
}

/** Connection string: plain DATABASE_URL first, then the generic
 *  Vercel Postgres variables (same fallback chain as legal-app). */
export function dbConnectionString(): string {
  return process.env.DATABASE_URL || process.env.POSTGRES_URL || "";
}

export function dbConfigured(): boolean {
  return Boolean(dbConnectionString());
}

export function getPool(): Pool {
  const connectionString = dbConnectionString();
  if (!connectionString) throw new Error("database is not configured");
  if (!globalThis.__relayPool) {
    globalThis.__relayPool = new Pool({
      connectionString,
      ssl: connectionString.includes("localhost")
        ? undefined
        : { rejectUnauthorized: false },
      max: 5,
    });
  }
  return globalThis.__relayPool;
}

export async function query<T = Record<string, unknown>>(
  text: string,
  params: unknown[] = [],
): Promise<T[]> {
  const res = await getPool().query(text, params as never[]);
  return res.rows as T[];
}

export function ensureSchema(): Promise<void> {
  if (!globalThis.__relaySchemaReady) {
    globalThis.__relaySchemaReady = (async () => {
      // Identity IS the keypair: the server stores public keys only.
      await query(`CREATE TABLE IF NOT EXISTS devices (
        pubkey TEXT PRIMARY KEY,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      // Channel creation is implicit; creator is the first signed key
      // to post to or add a member of the channel. `open` is derived
      // from the id prefix ('open:') at creation and stored for query
      // convenience; the two can never disagree.
      await query(`CREATE TABLE IF NOT EXISTS channels (
        id TEXT PRIMARY KEY,
        creator TEXT NOT NULL REFERENCES devices(pubkey),
        open BOOLEAN NOT NULL DEFAULT false,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS members (
        channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
        pubkey TEXT NOT NULL,
        added_by TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (channel_id, pubkey)
      )`);
      await query(
        `CREATE INDEX IF NOT EXISTS members_pubkey_idx ON members (pubkey)`,
      );
      // Payloads are ciphertext BYTEA; the server never sees plaintext
      // or channel keys. seq is a global bigserial: monotonic, and
      // ordering within a channel is by seq.
      await query(`CREATE TABLE IF NOT EXISTS messages (
        channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
        seq BIGSERIAL PRIMARY KEY,
        sender TEXT NOT NULL,
        client_msg_id TEXT NOT NULL,
        ciphertext BYTEA NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (channel_id, sender, client_msg_id)
      )`);
      await query(
        `CREATE INDEX IF NOT EXISTS messages_channel_seq_idx ON messages (channel_id, seq)`,
      );
      await query(
        `CREATE INDEX IF NOT EXISTS messages_created_idx ON messages (created_at)`,
      );
      // Dictionary write-back queue (v1.30): words the launchers
      // learned on-device, awaiting merge into the shared dictionary
      // file on GitHub. The queue holds words + counts ONLY — no
      // pubkey column, no attribution. A word's row is created by
      // the first proposal and never deleted; merged_at marks it
      // merged so re-proposals bump counts without resurrecting it.
      await query(`CREATE TABLE IF NOT EXISTS dict_proposals (
        word TEXT PRIMARY KEY,
        first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
        seen_count INT NOT NULL DEFAULT 1,
        source_count INT NOT NULL DEFAULT 0,
        merged_at TIMESTAMPTZ
      )`);
      await query(
        `CREATE INDEX IF NOT EXISTS dict_proposals_unmerged_idx ON dict_proposals (first_seen) WHERE merged_at IS NULL`,
      );
      // Distinct-source memory for source_count: (word, key hash)
      // pairs only. The hash is SHA-256 of the caller's public key —
      // public keys are public identifiers in this system (devices
      // table, message sender fields), and the hash exists solely so
      // a repeat proposal from the same key does not inflate the
      // distinct-source count. No pubkey is stored here.
      await query(`CREATE TABLE IF NOT EXISTS dict_proposal_sources (
        word TEXT NOT NULL REFERENCES dict_proposals(word) ON DELETE CASCADE,
        key_hash TEXT NOT NULL,
        PRIMARY KEY (word, key_hash)
      )`);
      // Shared AI key pool: contributor keys encrypted at rest,
      // released only to the module builder. fingerprint dedupes
      // the same key; revoke_hash gates contributor revocation.
      await query(`CREATE TABLE IF NOT EXISTS ai_keys (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        provider TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        iv BYTEA NOT NULL,
        ciphertext BYTEA NOT NULL,
        tag BYTEA NOT NULL,
        revoke_hash TEXT NOT NULL,
        failures INT NOT NULL DEFAULT 0,
        disabled_at TIMESTAMPTZ,
        revoked_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(
        `CREATE INDEX IF NOT EXISTS ai_keys_active_idx ON ai_keys (created_at) WHERE revoked_at IS NULL AND disabled_at IS NULL`,
      );
      // Calling numbers (v1.88): each profile key claims one 7-digit
      // number, derived deterministically from the key hash with
      // linear collision probing (lib/calls.ts). The number is a
      // public routing label only — identity stays the key.
      await query(`CREATE TABLE IF NOT EXISTS numbers (
        number TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL UNIQUE REFERENCES devices(pubkey),
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      // WebRTC signaling (v1.88): short-lived offer/answer/ICE
      // envelopes between two keys. Payload is opaque to the server
      // (clients encrypt with the DM key when they share one).
      // Rows expire: offers ring for 60s, other kinds live 120s;
      // expiry is enforced on read and rows are purged by the cron.
      await query(`CREATE TABLE IF NOT EXISTS call_signals (
        seq BIGSERIAL PRIMARY KEY,
        call_id TEXT NOT NULL,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        expires_at TIMESTAMPTZ NOT NULL
      )`);
      await query(
        `CREATE INDEX IF NOT EXISTS call_signals_recipient_idx ON call_signals (recipient, seq)`,
      );
      // Cloudflare Realtime SFU brokering (2026-11-30): the relay
      // holds the SFU app secret and proxies session/track calls
      // for signed, channel-authorized keys. Sessions map a
      // Cloudflare sessionId to its owner key + channel;
      // publishers announce live tracks listeners can pull.
      await query(`CREATE TABLE IF NOT EXISTS sfu_sessions (
        session_id TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS sfu_publishers (
        channel_id TEXT NOT NULL,
        pubkey TEXT NOT NULL,
        session_id TEXT NOT NULL,
        track_name TEXT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (channel_id, pubkey, track_name)
      )`);
    })().catch((err) => {
      globalThis.__relaySchemaReady = undefined;
      throw err;
    });
  }
  return globalThis.__relaySchemaReady;
}
