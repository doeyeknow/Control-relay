// Simple per-key rate limit: fixed 60-second window, in-memory.
// 600 requests/minute/key is far above anything a launcher client
// does (post a burst, pull a channel) and far below abuse volume.
// In-memory is deliberate for v1: one relay process. If the relay is
// ever scaled out, this moves into the DB with the same semantics.

const LIMIT = 600;
const WINDOW_MS = 60_000;

const buckets = new Map<string, { windowStart: number; count: number }>();

export function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || now - b.windowStart >= WINDOW_MS) {
    buckets.set(key, { windowStart: now, count: 1 });
    return true;
  }
  b.count += 1;
  return b.count <= LIMIT;
}

// Dictionary proposals: 100 NEW words per key per rolling 24 hours.
// Same in-memory, fixed-window shape as the request limit (one relay
// process; resets on restart, which only ever loosens the budget).
// The check is all-or-nothing: a batch that would exceed the budget
// is refused whole, so the client retries with fewer words or later.
const WORD_LIMIT = 100;
const WORD_WINDOW_MS = 24 * 60 * 60 * 1000;

const wordBuckets = new Map<string, { windowStart: number; words: number }>();

export function checkWordBudget(key: string, newWords: number): boolean {
  const now = Date.now();
  let b = wordBuckets.get(key);
  if (!b || now - b.windowStart >= WORD_WINDOW_MS) {
    b = { windowStart: now, words: 0 };
    wordBuckets.set(key, b);
  }
  if (b.words + newWords > WORD_LIMIT) return false;
  b.words += newWords;
  return true;
}
