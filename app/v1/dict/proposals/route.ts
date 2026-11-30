import { NextRequest, NextResponse } from "next/server";
import { RelayError, badRequest } from "@/lib/http";
import { fail, parseJson, prelude } from "@/lib/route-helpers";
import { checkWordBudget } from "@/lib/ratelimit";
import {
  dedupeWords,
  isValidProposalWord,
  submitProposals,
} from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/dict/proposals — propose words the launcher learned
// on-device for the shared dictionary. Same signed-request auth as
// every other /v1 route (prelude: registered key + 600 req/min),
// plus a 100-new-words-per-day-per-key budget.
//
// Body: {"words": ["quokka", "taos", ...]} — 1..100 words. Each word
// must be 2..30 chars, lowercase a-z, with at most one apostrophe
// strictly inside (the contraction shape). The batch is refused
// whole when any word is invalid or the daily budget is exceeded.
// The queue holds words + counts only — never who proposed what.
// See PROTOCOL.md §7.5.
const MAX_WORDS_PER_REQUEST = 100;

export async function POST(req: NextRequest) {
  try {
    const { pubkey: caller, rawBody } = await prelude(req);
    const body = parseJson(rawBody);

    const words = body.words;
    if (!Array.isArray(words)) {
      throw badRequest("bad_request", "Body must carry words: an array of strings.");
    }
    if (words.length === 0 || words.length > MAX_WORDS_PER_REQUEST) {
      throw badRequest(
        "bad_request",
        `words must contain 1..${MAX_WORDS_PER_REQUEST} entries.`,
      );
    }
    for (const w of words) {
      if (!isValidProposalWord(w)) {
        throw badRequest(
          "invalid_word",
          `Invalid proposal word: ${JSON.stringify(String(w))}. Words are 2..30 chars, lowercase a-z, with at most one apostrophe strictly inside.`,
        );
      }
    }
    const unique = dedupeWords(words);
    if (!checkWordBudget(caller, unique.length)) {
      throw new RelayError(
        429,
        "rate_limited",
        "Dictionary proposal budget exceeded (100 words per key per day).",
      );
    }
    const accepted = await submitProposals(caller, unique);
    return NextResponse.json({ ok: true, accepted }, { status: 201 });
  } catch (err) {
    return fail(err);
  }
}
