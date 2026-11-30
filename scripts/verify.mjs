// Control Relay — scripted end-to-end verification.
//
// Two-party round trip plus every refusal case in PROTOCOL.md.
// Run against a local server + local Postgres:
//   RELAY_BASE=http://localhost:3400 RELAY_CRON_SECRET=… DATABASE_URL=… \
//     node scripts/verify.mjs
// Exits non-zero if any assertion fails.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";
import pg from "pg";

const BASE = process.env.RELAY_BASE || "http://localhost:3400";
const CRON_SECRET = process.env.RELAY_CRON_SECRET || "";

let passed = 0;
let failed = 0;
function check(name, cond, detail = "") {
  if (cond) {
    passed += 1;
    console.log(`PASS  ${name}`);
  } else {
    failed += 1;
    console.log(`FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

function makeDevice() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return { pub: jwk.x, publicKey, privateKey };
}

function headersFor(dev, method, path, bodyStr, tsOverride) {
  const ts = String(tsOverride ?? Date.now());
  const bodyHash = createHash("sha256").update(bodyStr, "utf8").digest("hex");
  const payload = `${method}\n${path}\n${bodyHash}\n${ts}`;
  const sig = cryptoSign(null, Buffer.from(payload, "utf8"), dev.privateKey);
  return {
    "x-relay-pubkey": dev.pub,
    "x-relay-timestamp": ts,
    "x-relay-signature": sig.toString("base64url"),
    "content-type": "application/json",
  };
}

async function api(dev, method, path, body, opts = {}) {
  const bodyStr = body === undefined ? "" : JSON.stringify(body);
  const headers = opts.unsigned
    ? { "content-type": "application/json" }
    : headersFor(dev, method, path, opts.signBody ?? bodyStr, opts.tsOverride);
  const res = await fetch(BASE + path, {
    method,
    headers,
    body: body === undefined ? undefined : bodyStr,
  });
  let json = null;
  try {
    json = await res.json();
  } catch { /* some checks only need the status */ }
  return { status: res.status, json };
}

const chanPath = (id, suffix) =>
  `/v1/channels/${encodeURIComponent(id)}${suffix}`;

// AES-256-GCM exactly as PROTOCOL.md §6: nonce ‖ ciphertext ‖ tag.
function encryptBlob(key, plaintext) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([nonce, ct, cipher.getAuthTag()]).toString("base64");
}
function decryptBlob(key, b64) {
  const blob = Buffer.from(b64, "base64");
  const nonce = blob.subarray(0, 12);
  const tag = blob.subarray(blob.length - 16);
  const ct = blob.subarray(12, blob.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}
const fingerprint = (key) =>
  createHash("sha256").update(key).digest("hex").slice(0, 16);

async function main() {
  const A = makeDevice();
  const B = makeDevice();
  const C = makeDevice();
  const D = makeDevice(); // never registers

  // --- registration ---
  let r = await api(A, "POST", "/v1/devices", { pubkey: A.pub });
  check("register A → 201 created", r.status === 201 && r.json?.created === true, `got ${r.status} ${JSON.stringify(r.json)}`);
  r = await api(A, "POST", "/v1/devices", { pubkey: A.pub });
  check("re-register A → 200 idempotent", r.status === 200 && r.json?.created === false, `got ${r.status}`);
  r = await api(B, "POST", "/v1/devices", { pubkey: B.pub });
  check("register B → 201", r.status === 201, `got ${r.status}`);
  r = await api(C, "POST", "/v1/devices", { pubkey: C.pub });
  check("register C → 201", r.status === 201, `got ${r.status}`);
  r = await api(A, "POST", "/v1/devices", { pubkey: B.pub });
  check("register with mismatched body pubkey → 400 invalid_pubkey",
    r.status === 400 && r.json?.error === "invalid_pubkey", `got ${r.status} ${r.json?.error}`);
  r = await api(D, "GET", "/v1/channels");
  check("unregistered key → 401 unregistered_device",
    r.status === 401 && r.json?.error === "unregistered_device", `got ${r.status} ${r.json?.error}`);

  // --- private chat channel: create + invite ---
  const channelKey = randomBytes(32);
  const chatId = `chat:${fingerprint(channelKey)}`;
  r = await api(A, "POST", chanPath(chatId, "/members"), { pubkey: B.pub });
  check("A creates channel + invites B → 201", r.status === 201 && r.json?.added === true, `got ${r.status} ${JSON.stringify(r.json)}`);
  r = await api(A, "POST", chanPath(chatId, "/members"), { pubkey: B.pub });
  check("re-invite B → 200 added:false", r.status === 200 && r.json?.added === false, `got ${r.status}`);
  r = await api(B, "GET", "/v1/channels");
  check("B's channel list includes the chat channel",
    r.status === 200 && (r.json?.channels || []).some((c) => c.id === chatId),
    `got ${r.status} ${JSON.stringify(r.json?.channels?.map((c) => c.id))}`);

  // --- B posts an encrypted blob; A pulls and decrypts ---
  const plaintext = Buffer.from("hello from B — ciphertext at rest", "utf8");
  const blob = encryptBlob(channelKey, plaintext);
  const clientMsgId = randomUUID();
  r = await api(B, "POST", chanPath(chatId, "/messages"), { clientMsgId, ciphertext: blob });
  check("B posts encrypted blob → 201 with seq", r.status === 201 && Number.isInteger(r.json?.seq) && r.json?.duplicate === false, `got ${r.status} ${JSON.stringify(r.json)}`);
  const firstSeq = r.json?.seq;
  r = await api(A, "GET", chanPath(chatId, "/messages?after=0"));
  const msgs = r.json?.messages || [];
  check("A pulls exactly 1 message", r.status === 200 && msgs.length === 1, `got ${r.status} n=${msgs.length}`);
  check("pulled message is B's, with B's clientMsgId",
    msgs[0]?.sender === B.pub && msgs[0]?.clientMsgId === clientMsgId, JSON.stringify(msgs[0] ?? null));
  let roundTrip = false;
  try {
    roundTrip = msgs.length === 1 && decryptBlob(channelKey, msgs[0].ciphertext).equals(plaintext);
  } catch { roundTrip = false; }
  check("A decrypts the blob back to the plaintext", roundTrip);

  // --- duplicate post is idempotent ---
  r = await api(B, "POST", chanPath(chatId, "/messages"), { clientMsgId, ciphertext: blob });
  check("duplicate clientMsgId → 200 duplicate:true, same seq",
    r.status === 200 && r.json?.duplicate === true && r.json?.seq === firstSeq, `got ${r.status} ${JSON.stringify(r.json)}`);
  r = await api(A, "GET", chanPath(chatId, "/messages?after=0"));
  check("still exactly 1 message after the duplicate", (r.json?.messages || []).length === 1, `n=${(r.json?.messages || []).length}`);

  // --- non-member C is refused everywhere on the private channel ---
  r = await api(C, "GET", chanPath(chatId, "/messages?after=0"));
  check("C pull private → 403 not_a_member", r.status === 403 && r.json?.error === "not_a_member", `got ${r.status} ${r.json?.error}`);
  r = await api(C, "POST", chanPath(chatId, "/messages"), { clientMsgId: randomUUID(), ciphertext: blob });
  check("C post private → 403 not_a_member", r.status === 403 && r.json?.error === "not_a_member", `got ${r.status} ${r.json?.error}`);
  r = await api(C, "POST", chanPath(chatId, "/members"), { pubkey: C.pub });
  check("C self-invite → 403 not_a_member", r.status === 403 && r.json?.error === "not_a_member", `got ${r.status} ${r.json?.error}`);
  r = await api(C, "GET", "/v1/channels");
  check("private channel absent from C's list",
    !(r.json?.channels || []).some((c) => c.id === chatId));

  // --- signature failures ---
  r = await api(B, "GET", "/v1/channels", undefined, { unsigned: true });
  check("unsigned request → 401 unauthorized", r.status === 401 && r.json?.error === "unauthorized", `got ${r.status} ${r.json?.error}`);
  r = await api(B, "POST", chanPath(chatId, "/messages"),
    { clientMsgId: randomUUID(), ciphertext: blob },
    { signBody: JSON.stringify({ clientMsgId: "tampered", ciphertext: blob }) });
  check("signature over a different body → 401 unauthorized", r.status === 401 && r.json?.error === "unauthorized", `got ${r.status} ${r.json?.error}`);
  r = await api(B, "GET", "/v1/channels", undefined, { tsOverride: Date.now() - 10 * 60 * 1000 });
  check("timestamp 10 min old → 401 stale_timestamp", r.status === 401 && r.json?.error === "stale_timestamp", `got ${r.status} ${r.json?.error}`);

  // --- limits ---
  const bigBlob = randomBytes(256 * 1024 + 1).toString("base64");
  r = await api(B, "POST", chanPath(chatId, "/messages"), { clientMsgId: randomUUID(), ciphertext: bigBlob });
  check("ciphertext over 256 KB → 413 payload_too_large", r.status === 413 && r.json?.error === "payload_too_large", `got ${r.status} ${r.json?.error}`);
  r = await api(A, "POST", chanPath("open:7", "/members"), { pubkey: B.pub });
  check("member-add on open channel → 400 open_channel", r.status === 400 && r.json?.error === "open_channel", `got ${r.status} ${r.json?.error}`);

  // --- open channel: any registered key may post and pull ---
  const openPlain = Buffer.from("open slot burst (unencrypted by design)", "utf8").toString("base64");
  r = await api(C, "POST", chanPath("open:7", "/messages"), { clientMsgId: randomUUID(), ciphertext: openPlain });
  check("C (non-member) posts to open:7 → 201", r.status === 201, `got ${r.status} ${JSON.stringify(r.json)}`);
  r = await api(A, "GET", chanPath("open:7", "/messages?after=0"));
  check("A (never posted) pulls open:7 → 200 with C's message",
    r.status === 200 && (r.json?.messages || []).length === 1 && r.json.messages[0].sender === C.pub,
    `got ${r.status} n=${(r.json?.messages || []).length}`);
  r = await api(C, "GET", "/v1/channels");
  check("open:7 appears in C's list after posting",
    (r.json?.channels || []).some((c) => c.id === "open:7" && c.open === true));

  // --- purge: guard, then 30-day expiry end to end ---
  let res = await fetch(`${BASE}/api/cron/purge`, { method: "POST" });
  check("purge without bearer → 401", res.status === 401, `got ${res.status}`);
  if (process.env.DATABASE_URL) {
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    await pool.query(`UPDATE messages SET created_at = now() - interval '31 days' WHERE channel_id = 'open:7'`);
    await pool.end();
    res = await fetch(`${BASE}/api/cron/purge`, {
      method: "POST",
      headers: { authorization: `Bearer ${CRON_SECRET}` },
    });
    const pj = await res.json().catch(() => null);
    check("purge with bearer → 200, deleted ≥ 1", res.status === 200 && (pj?.deleted ?? 0) >= 1, `got ${res.status} ${JSON.stringify(pj)}`);
    r = await api(A, "GET", chanPath("open:7", "/messages?after=0"));
    check("expired message is gone from open:7", (r.json?.messages || []).length === 0, `n=${(r.json?.messages || []).length}`);
    r = await api(A, "GET", chanPath(chatId, "/messages?after=0"));
    check("fresh private message survives the purge", (r.json?.messages || []).length === 1, `n=${(r.json?.messages || []).length}`);
  } else {
    check("purge expiry (needs DATABASE_URL for the aging step)", false, "DATABASE_URL not set in verify env");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("verify crashed:", err);
  process.exit(2);
});
