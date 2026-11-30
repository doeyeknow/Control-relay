# Control Relay

A small self-hosted store-and-forward relay that replaces Matrix for
the Control Launcher. Chat and the walkie-talkie's internet path run
over it with **no account registration anywhere**: a device's identity
is an Ed25519 keypair, every request is signed with it, and all
payloads are ciphertext encrypted on the client with the channel key.
The server stores public keys and opaque blobs only — it can see
metadata (channel, sender key, time, size) and nothing else.

- **Client contract:** [PROTOCOL.md](PROTOCOL.md) — key formats,
  signature construction, channel-id derivation, encryption, errors.
- **Stack:** Next.js 14 + TypeScript + Postgres (`pg`), mirroring
  `~/workspace/legal-app` (lazy `pg` Pool via `DATABASE_URL` with the
  same fallback chain, schema created idempotently at first use).
- **Status:** code + local verification only. Not deployed, no Vercel
  project, no DNS (deliberately — deployment is a separate step).

## Run locally

```bash
cp .env.example .env.local   # set DATABASE_URL
npm run dev                  # http://localhost:3400
```

## Verify

With a local Postgres and the server running (`npm run build &&
npm run start`) against it:

```bash
RELAY_BASE=http://localhost:3400 \
RELAY_CRON_SECRET=<same as server CRON_SECRET> \
DATABASE_URL=postgres://… \
npm run verify
```

`scripts/verify.mjs` runs a scripted two-party round trip (register,
invite, post, pull, decrypt) plus the refusal cases: non-member
post/pull, unsigned and tampered requests, replayed timestamps,
duplicate `clientMsgId`, open-channel posting by a non-member, the
256 KB cap, member-add on an open channel, and the 30-day purge.

## Layout

- `app/v1/devices` — key registration (signature = proof of possession)
- `app/v1/channels` — list your channels
- `app/v1/channels/[id]/members` — member invites
- `app/v1/channels/[id]/messages` — post / pull ciphertext blobs
- `app/api/cron/purge` — 30-day message expiry (CRON_SECRET-guarded)
- `lib/auth.ts` — Ed25519 request-signature verification
- `lib/store.ts` — channels, members, messages, purge
- `lib/db.ts` — pool + idempotent schema (devices, channels, members, messages)
