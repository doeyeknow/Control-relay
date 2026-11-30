# Control Relay — Protocol v1

The client contract for the Control Relay, the store-and-forward server
behind the Control Launcher's chat and the walkie-talkie's internet
path. It replaces Matrix: there are **no accounts, no usernames, no
passwords, no sign-up**. A device's identity *is* an Ed25519 keypair
generated on the device and stored in its Control profile.

This document is self-contained. The Android client (v1.3) is built
against it exactly.

## 1. What the server is — and is not

The relay stores ciphertext blobs and forwards them to channel members.
It is not a social network: no profiles, no presence, no discovery, no
media store beyond message blobs, no federation.

**What the server can see (metadata):** channel ids, sender public
keys, member lists, message timestamps, and ciphertext sizes.
**What the server can never see:** message contents, channel keys,
private keys, real names, or contact lists. Payloads are encrypted on
the client with the channel key (§6) before they are sent; the server
stores and forwards opaque bytes.

## 2. Keys and identity

- Algorithm: **Ed25519** (Node `crypto`, Android via the same curve —
  any standard Ed25519 implementation).
- A keypair is generated once per profile and kept in the profile.
  The private key never leaves the device except inside the user's own
  encrypted profile export (the relay is never involved in that).
- **Public key encoding, everywhere in this protocol:** base64url
  (RFC 4648 §5) **without padding**, of the raw 32-byte public key —
  always exactly 43 characters. (In Node: generate the pair, export
  the public key as JWK and take its `x` value; it is already in this
  form.)
- There is no recovery. Lose the private key and that identity is
  gone; a new keypair is a new identity, and channel members must
  re-add it. This is by design.

## 3. Request signing (every request, no exceptions)

Every `/v1` request carries three headers:

| Header              | Value |
|---------------------|-------|
| `x-relay-pubkey`    | The caller's public key (§2 encoding). |
| `x-relay-timestamp` | Unix time in **milliseconds**, decimal string, no whitespace. |
| `x-relay-signature` | base64url without padding (86 chars) of the Ed25519 signature described below. |

The signed payload is the UTF-8 string:

```
<METHOD>\n<PATH>\n<BODY-HASH>\n<TIMESTAMP>
```

- `METHOD` — uppercase HTTP method (`GET`, `POST`).
- `PATH` — the exact request path **including the query string**,
  exactly as sent: percent-encoding and all. Channel ids are
  percent-encoded when they appear in a path (§5), and the *encoded*
  form is what gets signed.
- `BODY-HASH` — lowercase hex SHA-256 of the **raw request body
  bytes**. For requests without a body (all GETs) this is the SHA-256
  of the empty string:
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- `TIMESTAMP` — the exact string sent in `x-relay-timestamp`.

**Replay guard:** the server rejects any request whose timestamp is
more than **5 minutes** from server time, in either direction
(error `stale_timestamp`). Sign at send time; never reuse a signature.

Requests with missing/malformed headers or a signature that does not
verify are rejected `401 unauthorized`. Except for registration (§4),
a well-signed request from a key that has not registered is rejected
`401 unregistered_device`.

## 4. Registration

```
POST /v1/devices
Body: { "pubkey": "<your public key>" }
```

The signature headers are the proof of possession: the call must be
signed by the private key matching `pubkey`, and the header pubkey
must equal the body pubkey. The server stores the public key and
nothing else.

- New key: `201 { "pubkey": "…", "registered": true, "created": true }`
- Already registered: `200` with `"created": false` (idempotent —
  safe to call on every app start).

## 5. Channels and channel ids

A **channel** is the unit of conversation: a walkie-talkie slot, a
chat group, or a DM pair. Channels are created **implicitly**: the
first signed member-add or post to a channel id creates it and
records the signer as its **creator** (and, for private channels, as
its first member). There is no create endpoint.

A channel id is derived **on the client** from the channel's key or
slot number. It never contains the key itself — only a fingerprint
of it. Ids are 1–128 chars from `[A-Za-z0-9:_-]` and take exactly
four forms:

| Kind | Form | Meaning |
|------|------|---------|
| Walkie open slot | `open:<n>` | `n` = slot number, integer 1..50. **Public by design:** any registered key may post and pull. |
| Walkie private slot | `priv:<n>:<fp>` | `n` = slot number 1..50; `<fp>` = fingerprint of the channel key (below). Member-only. |
| Chat channel | `chat:<fp>` | Fingerprint of the chat channel key. Member-only. |
| DM channel | `dm:<fp>` | Fingerprint of the DM key (§5.1). Member-only; exactly the two contact parties are members. |

**Fingerprint:** `fp = hex(first 8 bytes of SHA-256(channelKey))` —
16 lowercase hex characters.

**Channel key:** 32 random bytes, generated by the channel creator,
held only by members, shared out-of-band (§6). The server never sees
it; it sees only the fingerprint inside the id.

Whether a channel is open is decided by the id prefix alone
(`open:` ⇒ open). It cannot be changed after creation, and no request
can make an `open:` channel private or a private channel open.

When a channel id appears in a URL path it is percent-encoded
(`encodeURIComponent`), e.g. channel `priv:7:0123456789abcdef` is
requested as `/v1/channels/priv%3A7%3A0123456789abcdef/messages`.
Sign the encoded path (§3).

### 5.1 DM channels

During the existing contact exchange (QR or file), the two parties
establish a random 32-byte **DM key** known to both of them (the
exchange payload carries it, encrypted with the profile/contact
material as that flow already defines — the relay plays no part).
Both sides derive `dm:<fp>` from it. Each party adds the other as a
member (§7.3); either may make the first add once the channel exists.

## 6. Encryption (client-side, mandatory for private channels)

Payloads on private, chat, and DM channels are encrypted with the
channel key before posting. The scheme matches the launcher's
profile export so one implementation serves both:

- **AES-256-GCM** with the 32-byte channel key.
- A fresh random **12-byte nonce** per message.
- The posted blob is `nonce ‖ ciphertext ‖ 16-byte GCM tag`,
  base64-encoded (standard alphabet, with padding) into the
  `ciphertext` field (§7.2).

The plaintext inside is the client's business:

- **Walkie bursts:** the raw IMA-ADPCM audio bytes of the burst,
  exactly as the local transports carry them.
- **Walkie texts:** a small JSON envelope
  `{"t":"text","w":"<coded>","ld":true?,"wdt":"<teach>"?}` — the
  text is word-dictionary coded (launcher v1.32+) on the `"w"`
  key; `"ld"` marks a low-data text. Legacy envelopes carry the
  text on a `"text"` key, with or without a `"wd"` marker;
  receivers accept both shapes.
- **Chat messages:** UTF-8 text; clients wrap it in a small
  JSON envelope `{"type":"text","w":"<coded>","wdt":"<teach>"?,"ts":…}`
  (launcher v1.32+; the coded payload on `"w"`, legacy
  envelopes on `"text"` with or without `"wd"`) so future kinds
  (reactions, edits) have somewhere to live. The server does
  not inspect it either way.

**Open walkie channels** are public by design. Clients *may* post
bursts unencrypted (any Control device tuned to that slot must be
able to hear them); if a client encrypts an open-channel post, only
holders of that key can read it and other listeners will see an
undecryptable blob. The server treats both identically.

## 7. Endpoints

All responses are JSON. Errors are `{ "error": "<code>", "message":
"<human-readable>" }` — codes are stable, messages may change (§8).

### 7.1 List your channels

```
GET /v1/channels
→ 200 { "channels": [ {
    "id": "priv:7:0123456789abcdef",
    "open": false,
    "creator": "<pubkey>",
    "createdAt": "2026-11-10T…Z",
    "memberCount": 3,
    "lastSeq": 128
} ] }
```

Lists every channel the caller is a member of. Open channels join
this list once the caller has **posted** to them (posting adds the
poster to the open channel's member list for listing purposes;
merely pulling an open channel does not).

### 7.2 Post a message

```
POST /v1/channels/:id/messages
Body: { "clientMsgId": "<unique per sender>", "ciphertext": "<base64 blob>" }
→ 201 { "channelId": "…", "seq": 129, "duplicate": false }
```

- `clientMsgId`: 1–128 chars, chosen by the client, unique per
  (channel, sender). Use a UUID.
- `ciphertext`: the §6 blob, base64. Decoded size ≤ **256 KB**.
- **Idempotent:** re-posting the same `clientMsgId` from the same
  sender to the same channel stores nothing new and returns
  `200 { …, "seq": <original seq>, "duplicate": true }`. Retries are
  always safe.
- Private channel: members only (`403 not_a_member`). Open channel:
  any registered key.
- `seq` is a server-wide monotonically increasing integer. Within a
  channel, messages are ordered by `seq`; clients track the highest
  `seq` they have seen per channel and pull from there.

### 7.3 Add a member

```
POST /v1/channels/:id/members
Body: { "pubkey": "<member public key to add>" }
→ 201 { "channelId": "…", "member": "<pubkey>", "added": true }
  (already a member → 200 with "added": false)
```

- The signer must be an existing member — or, when the channel does
  not exist yet, the signer creates it as creator and may make the
  first adds (including adding themselves' counterparties).
- This *is* the invite: there is no accept step on the server. The
  inviting client shares the channel key with the invitee out-of-band
  (the walkie private-channel join QR already carries slot + key;
  chat/DM keys travel in the contact exchange). A member who was
  added but never received the key can pull only ciphertext they
  cannot read — the server cannot fix that and does not try.
- The added key need not be registered yet; it must register (§4)
  before it can call the API itself.
- Open channels: `400 open_channel` — there is no member gate to add
  anyone to.
- There is no remove-member endpoint in v1. A private channel whose
  membership must change is replaced: create a channel with a new key
  (hence a new id) and invite the wanted members.

### 7.4 Pull messages

```
GET /v1/channels/:id/messages?after=<seq>&limit=<n>
→ 200 { "channelId": "…", "nextAfter": 131, "messages": [ {
    "seq": 130,
    "sender": "<pubkey>",
    "clientMsgId": "…",
    "ciphertext": "<base64 blob>",
    "createdAt": "2026-11-10T…Z"
} ] }
```

- `after` defaults to 0 (from the beginning of retained history);
  `limit` defaults to 200, maximum 500.
- `nextAfter` is the `seq` to pass as `after` on the next pull (the
  last returned `seq`, or the passed `after` when the list is empty).
- Private channel: members only (`403 not_a_member`); a private
  channel that does not exist is `404 channel_not_found`. An open
  channel that has never been posted to returns an empty list.
- **Retention: messages expire 30 days after posting** and are purged
  (see §9). A client that has been offline longer than that has a
  permanent gap; `seq` jumps are how it can tell.

### 7.5 Propose dictionary words

```
POST /v1/dict/proposals
Body: { "words": ["quokka", "taos"] }
→ 201 { "ok": true, "accepted": 2 }
```

The dictionary write-back (launcher v1.30): a phone submits words it
learned on-device so they can be merged into the shared dictionary
file on GitHub. Same signed-request auth as every other `/v1` route
(registered key + 600 req/min), plus a **100-words-per-day-per-key**
budget — a batch that would exceed it is refused whole (`429
rate_limited`), so the client retries with fewer words or later.

- `words`: 1–100 entries. Each word must be **2–30 chars, lowercase
  a-z, with at most one apostrophe strictly inside** (the contraction
  shape: `don't`, `i'm`). Any invalid word refuses the whole batch
  (`400 invalid_word`). Duplicates inside a batch are collapsed.
- The queue holds **words + counts only** — never who proposed what.
  Repeat submissions bump `seen_count`; `source_count` bumps only
  when a new key proposes the word. A merged word keeps counting but
  never re-enters the queue.
- The server does not know the dictionary's contents; words already
  in the shared file are dropped by the merge job, not here.

### 7.6 Read / ack the proposal queue (merge job only)

```
GET /v1/dict/queue
→ 200 { "words": [ { "word": "quokka", "firstSeen": "2026-11-16T…Z",
        "seenCount": 3, "sourceCount": 2 } ], "count": 1 }

POST /v1/dict/queue/ack
Body: { "words": ["quokka"] }
→ 200 { "ok": true, "acked": 1 }
```

Called by the merge job, **not by phones**: guarded by `CRON_SECRET`
as a Bearer token (same pattern as `/api/cron/purge`), not by a
signed request. The queue lists unmerged words oldest-first — the
merge job appends them to the dictionary file in this order, bumps
the dictionary version, pushes to GitHub, and only then acks. Ack is
idempotent: unknown words are ignored. Phones never write to GitHub
directly and never hold a GitHub credential.

## 8. Errors

| HTTP | `error` code | Meaning |
|------|--------------|---------|
| 400 | `bad_json` | Body is not a JSON object. |
| 400 | `bad_request` | A field is missing or malformed (see `message`). |
| 400 | `invalid_pubkey` | A public key is not canonical base64url-of-32-bytes, or (registration) does not match the signing key. |
| 400 | `invalid_channel_id` | Channel id is not one of the §5 forms. |
| 400 | `invalid_client_msg_id` | `clientMsgId` missing, empty, or over 128 chars. |
| 400 | `open_channel` | Member-add attempted on an open channel. |
| 400 | `invalid_word` | A proposed dictionary word is not 2–30 lowercase a-z chars with at most one internal apostrophe. |
| 401 | `unauthorized` | Signature headers missing/malformed, or signature does not verify. |
| 401 | `stale_timestamp` | Timestamp more than 5 minutes from server time. |
| 401 | `unregistered_device` | Signed by a key that has not registered (§4). |
| 403 | `not_a_member` | Private-channel post/pull/member-add by a non-member. |
| 404 | `channel_not_found` | Private channel does not exist (pull only). |
| 413 | `payload_too_large` | Decoded ciphertext over 256 KB. |
| 429 | `rate_limited` | Over 600 requests/minute for this key, or over 100 dictionary words/day for this key. Back off; do not retry in a tight loop. |
| 503 | `not_configured` / `unavailable` | Relay database not configured or unreachable. |

## 9. Housekeeping

- **Expiry:** a cron-guarded `POST /api/cron/purge` (Bearer
  `CRON_SECRET`, the Vercel Cron convention) deletes messages older
  than 30 days and reports how many. Channels and memberships are not
  expired.
- **Rate limit:** 600 requests/minute per public key, fixed window.
- **Sizes:** ciphertext ≤ 256 KB decoded; `clientMsgId` ≤ 128 chars;
  channel ids ≤ 128 chars.

## 10. Worked flow (chat channel between two devices)

1. Both devices generate keypairs; both `POST /v1/devices`.
2. Alice creates a chat channel: generates a 32-byte channel key,
   derives `chat:<fp>`, and shares the key with Bob in their contact
   exchange (QR/file), along with her pubkey.
3. Alice `POST /v1/channels/chat%3A<fp>/members {pubkey: Bob}` —
   creates the channel, Alice is creator + first member, Bob added.
4. Bob writes a message: builds the §6 blob under the channel key,
   `POST …/messages {clientMsgId: <uuid>, ciphertext: <blob>}` →
   `seq`.
5. Alice `GET …/messages?after=<lastSeq>` and decrypts each blob
   with the channel key. The server saw: a blob, from Bob's key, to
   channel `chat:<fp>`, at a time, of a size. Nothing else.

The walkie internet path is the same flow with `priv:<n>:<fp>` (or
`open:<n>`) channels and ADPCM audio as the plaintext.

## 11. Calling numbers and WebRTC signaling (v1.88)

Each registered key may claim one **7-digit calling number**
(1000000–9999999). The number is derived deterministically:
SHA-256 of the raw public key, first 4 bytes as an unsigned int,
mod 9,000,000, plus 1,000,000; on collision with another key the
server probes +1 (wrapping) until a free number is found. First
come keeps the number; re-claiming returns the same number. The
number is a public routing label only — identity remains the key.

- `POST /v1/numbers/claim` → `{number, pubkey}`.
- `GET /v1/numbers/lookup?number=<7 digits>` → `{number, pubkey}`,
  or 404 `unknown_number`. The public key is all that is returned.

**Signaling.** Voice/video calls are WebRTC; media flows
peer-to-peer (or through a TURN server, below) and never touches
the relay. Offer/answer/ICE envelopes travel as short-lived
signals:

- `POST /v1/calls/signal {callId, to, kind, payload}` — `kind` is
  `offer`, `answer`, `ice`, `decline`, or `end`; `payload` is an
  opaque string (≤ 64K chars). Clients that share a DM key
  encrypt the payload with it; the server stores opaque text
  either way. Offers expire after 60 seconds (ring timeout);
  other kinds after 120 seconds.
- `GET /v1/calls/inbox?since=<seq>` → unexpired signals addressed
  to the caller, oldest first. Clients poll while listening.

**ICE servers.** `GET /v1/turn-credentials` returns ICE server
entries: public STUN always; TURN entries only when the relay is
configured with `TURN_URLS` and `TURN_SECRET`, as time-limited
credentials (username `<expiry-unix>:<label>`, credential =
base64 HMAC-SHA1 of the username under the secret, 1-hour TTL —
the coturn REST scheme). When TURN is not configured the response
says `configured: false` plainly. The relay never carries call
media; a TURN service, when present, is separate infrastructure.
