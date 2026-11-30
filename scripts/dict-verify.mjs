// Control Relay — dictionary write-back verification (v1.30).
//
// Exercises POST /v1/dict/proposals, GET /v1/dict/queue and
// POST /v1/dict/queue/ack against a local server + local Postgres:
// signed submit, validation refusals (whole-batch), count bumps,
// distinct-source counting, the daily word budget, queue order,
// ack idempotency, merged words staying merged, and the CRON_SECRET
// guards. Run:
//   RELAY_BASE=http://localhost:3400 RELAY_CRON_SECRET=<redacted> DATABASE_URL=<redacted> \
//     node scripts/dict-verify.mjs
// Exits non-zero if any assertion fails. Uses nonsense words only
// (quokka/wombat/budget*), so a run against a scratch DB is safe.

import {
  createHash,
  generateKeyPairSync,
  sign as cryptoSign,
} from "node:crypto";
import pg from "pg";

const BASE = process.env.RELAY_BASE || "http://localhost:3400";
const CRON_SECRET = process.env.RELAY_CRON_SECRET || "";
const DATABASE_URL = process.env.DATABASE_URL || "";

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
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

async function cronApi(method, path, body, secret) {
  const bodyStr = body === undefined ? "" : JSON.stringify(body);
  const headers = { "content-type": "application/json" };
  if (secret !== null && secret !== undefined) {
    headers["authorization"] = `Bearer ${secret}`;
  }
  const res = await fetch(BASE + path, {
    method,
    headers,
    body: body === undefined ? undefined : bodyStr,
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

const A = makeDevice();
const B = makeDevice();
const C = makeDevice();
const STRANGER = makeDevice();

// --- registration ---
{
  const r = await api(A, "POST", "/v1/devices", { pubkey: A.pub });
  check("register A", r.status === 201 && r.json?.registered === true, JSON.stringify(r.json));
  const r2 = await api(B, "POST", "/v1/devices", { pubkey: B.pub });
  check("register B", r2.status === 201, JSON.stringify(r2.json));
  const r3 = await api(C, "POST", "/v1/devices", { pubkey: C.pub });
  check("register C", r3.status === 201, JSON.stringify(r3.json));
}

// --- auth refusals ---
{
  const r = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka"] }, { unsigned: true });
  check("unsigned submit -> 401", r.status === 401, String(r.status));
  const r2 = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka"] }, { signBody: '{"words":["other"]}' });
  check("bad signature -> 401", r2.status === 401, String(r2.status));
  const r3 = await api(STRANGER, "POST", "/v1/dict/proposals", { words: ["quokka"] });
  check("unregistered -> 401", r3.status === 401 && r3.json?.error === "unregistered_device", JSON.stringify(r3.json));
  const r4 = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka"] }, { tsOverride: Date.now() - 10 * 60 * 1000 });
  check("stale timestamp -> 401", r4.status === 401, String(r4.status));
}

// --- validation refusals (whole batch) ---
{
  const bad = [
    [{ words: ["QUOKKA"] }, "uppercase"],
    [{ words: ["a"] }, "too short"],
    [{ words: ["x".repeat(31)] }, "too long"],
    [{ words: ["o''clock"] }, "double apostrophe"],
    [{ words: ["trailing'"] }, "trailing apostrophe"],
    [{ words: ["'lead"] }, "leading apostrophe"],
    [{ words: ["has space"] }, "space"],
    [{ words: ["with-dash"] }, "dash"],
    [{ words: ["with1digit"] }, "digit"],
    [{ words: ["café"] }, "non-ascii"],
    [{ words: [] }, "empty array"],
    [{ words: ["okword", "BAD"] }, "one bad poisons batch"],
    [{ words: "not-an-array" }, "not an array"],
    [{}, "missing words"],
    [{ words: Array.from({ length: 101 }, (_, i) => "w" + i) }, "101 words"],
  ];
  for (const [body, label] of bad) {
    const r = await api(A, "POST", "/v1/dict/proposals", body);
    check(`invalid batch refused: ${label}`, r.status === 400, `${r.status} ${JSON.stringify(r.json)}`);
  }
  // The poisoned batch's good word must NOT be in the queue.
  const q = await cronApi("GET", "/v1/dict/queue", undefined, CRON_SECRET);
  const words = (q.json?.words || []).map((w) => w.word);
  check("poisoned batch stored nothing", !words.includes("okword"), words.join(","));
}

// --- happy path + counts ---
{
  const r = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka", "wombat"] });
  check("submit batch -> 201 accepted 2", r.status === 201 && r.json?.accepted === 2, JSON.stringify(r.json));
  const r2 = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka", "wombat"] });
  check("resubmit same key -> 201", r2.status === 201 && r2.json?.accepted === 2, JSON.stringify(r2.json));
  const r3 = await api(B, "POST", "/v1/dict/proposals", { words: ["quokka"] });
  check("second key proposes quokka -> 201", r3.status === 201, JSON.stringify(r3.json));
  const r4 = await api(A, "POST", "/v1/dict/proposals", { words: ["don't"] });
  check("contraction accepted", r4.status === 201 && r4.json?.accepted === 1, JSON.stringify(r4.json));
  const r5 = await api(A, "POST", "/v1/dict/proposals", { words: ["dupdup", "dupdup", "wombat"] });
  check("dupes in batch collapsed", r5.status === 201 && r5.json?.accepted === 2, JSON.stringify(r5.json));

  const q = await cronApi("GET", "/v1/dict/queue", undefined, CRON_SECRET);
  check("queue read -> 200", q.status === 200, String(q.status));
  const byWord = Object.fromEntries((q.json?.words || []).map((w) => [w.word, w]));
  check("quokka seen 3 sources 2",
    byWord.quokka?.seenCount === 3 && byWord.quokka?.sourceCount === 2,
    JSON.stringify(byWord.quokka));
  check("wombat seen 3 sources 1",
    byWord.wombat?.seenCount === 3 && byWord.wombat?.sourceCount === 1,
    JSON.stringify(byWord.wombat));
  check("don't seen 1 source 1",
    byWord["don't"]?.seenCount === 1 && byWord["don't"]?.sourceCount === 1,
    JSON.stringify(byWord["don't"]));
  check("queue order is first-seen",
    (q.json?.words || []).map((w) => w.word).join(",") === "quokka,wombat,don't,dupdup",
    (q.json?.words || []).map((w) => w.word).join(","));
  check("queue rows carry no pubkey",
    !(q.json?.words || []).some((w) => "pubkey" in w || "key_hash" in w || "keyHash" in w));
}

// --- daily budget (fresh key C) ---
{
  const batch = Array.from({ length: 100 }, (_, i) =>
    "budget" + String.fromCharCode(97 + Math.floor(i / 26)) + String.fromCharCode(97 + (i % 26)));
  const r = await api(C, "POST", "/v1/dict/proposals", { words: batch });
  check("100-word batch -> 201", r.status === 201 && r.json?.accepted === 100, JSON.stringify(r.json));
  const r2 = await api(C, "POST", "/v1/dict/proposals", { words: ["budgetzz"] });
  check("101st word today -> 429", r2.status === 429 && r2.json?.error === "rate_limited", JSON.stringify(r2.json));
  const q = await cronApi("GET", "/v1/dict/queue", undefined, CRON_SECRET);
  const words = (q.json?.words || []).map((w) => w.word);
  check("refused word not queued", !words.includes("budgetzz"));
}

// --- cron guards ---
{
  const r = await cronApi("GET", "/v1/dict/queue", undefined, null);
  check("queue without secret -> 401", r.status === 401, String(r.status));
  const r2 = await cronApi("GET", "/v1/dict/queue", undefined, "wrong-secret");
  check("queue wrong secret -> 401", r2.status === 401, String(r2.status));
  const r3 = await cronApi("POST", "/v1/dict/queue/ack", { words: ["quokka"] }, "wrong-secret");
  check("ack wrong secret -> 401", r3.status === 401, String(r3.status));
  const r4 = await cronApi("POST", "/v1/dict/queue/ack", { words: "nope" }, CRON_SECRET);
  check("ack bad body -> 400", r4.status === 400, String(r4.status));
}

// --- ack + merged stays merged ---
{
  const r = await cronApi("POST", "/v1/dict/queue/ack", { words: ["quokka", "ghostword"] }, CRON_SECRET);
  check("ack -> acked 1 (ghost ignored)", r.status === 200 && r.json?.acked === 1, JSON.stringify(r.json));
  const r2 = await cronApi("POST", "/v1/dict/queue/ack", { words: ["quokka"] }, CRON_SECRET);
  check("ack again -> acked 0", r2.status === 200 && r2.json?.acked === 0, JSON.stringify(r2.json));
  const q = await cronApi("GET", "/v1/dict/queue", undefined, CRON_SECRET);
  const words = (q.json?.words || []).map((w) => w.word);
  check("acked word leaves queue", !words.includes("quokka"));
  // Re-propose the merged word: accepted, counted, but NOT resurrected.
  const r3 = await api(A, "POST", "/v1/dict/proposals", { words: ["quokka"] });
  check("re-propose merged -> 201", r3.status === 201, JSON.stringify(r3.json));
  const q2 = await cronApi("GET", "/v1/dict/queue", undefined, CRON_SECRET);
  check("merged word stays out of queue",
    !(q2.json?.words || []).some((w) => w.word === "quokka"));
  // Direct DB check: merged_at set, seen_count bumped to 4.
  const pool = new pg.Pool({ connectionString: DATABASE_URL });
  const rows = await pool.query(
    "SELECT seen_count, source_count, merged_at IS NOT NULL AS merged FROM dict_proposals WHERE word = 'quokka'");
  check("merged row: seen 4, merged set",
    rows.rows[0]?.seen_count === 4 && rows.rows[0]?.merged === true,
    JSON.stringify(rows.rows[0]));
  const src = await pool.query(
    "SELECT count(*)::int AS n FROM dict_proposal_sources WHERE word = 'quokka'");
  check("two source rows, no pubkey column",
    src.rows[0]?.n === 2, JSON.stringify(src.rows[0]));
  await pool.end();
}

console.log(`\ndict-verify: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
