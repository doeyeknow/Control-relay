import { NextRequest, NextResponse } from "next/server";
import { RelayError, badRequest } from "@/lib/http";
import { fail, parseJson, prelude } from "@/lib/route-helpers";
import {
  addMember,
  ensureChannel,
  getChannel,
  getMessages,
  postMessage,
  requireMembership,
  validateChannelId,
} from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Decoded ciphertext cap: 256 KB. Walkie audio bursts are a few KB;
// this leaves generous headroom for chat attachments-as-blobs while
// keeping the relay a relay, not a file store.
const MAX_CIPHERTEXT_BYTES = 256 * 1024;

// POST /v1/channels/:id/messages — post one ciphertext blob.
// Member-only on private channels; any registered key on open ones.
// Creates the channel implicitly when it does not exist yet.
// Idempotent on (channel, sender, clientMsgId).
export async function POST(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  try {
    const channelId = decodeURIComponent(params.id);
    validateChannelId(channelId);
    const { pubkey: caller, rawBody } = await prelude(req);
    const body = parseJson(rawBody);

    const clientMsgId = body.clientMsgId;
    if (
      typeof clientMsgId !== "string" ||
      clientMsgId.length === 0 ||
      clientMsgId.length > 128
    ) {
      throw badRequest(
        "invalid_client_msg_id",
        "clientMsgId must be a string of 1..128 characters, unique per message from this sender.",
      );
    }
    const ciphertextB64 = body.ciphertext;
    if (typeof ciphertextB64 !== "string" || ciphertextB64.length === 0) {
      throw badRequest(
        "bad_request",
        "ciphertext must be a non-empty base64 string (the encrypted blob; see PROTOCOL.md §6).",
      );
    }
    let ciphertext: Buffer;
    try {
      ciphertext = Buffer.from(ciphertextB64, "base64");
    } catch {
      throw badRequest("bad_request", "ciphertext is not valid base64.");
    }
    if (ciphertext.length === 0) {
      throw badRequest("bad_request", "ciphertext decodes to zero bytes.");
    }
    if (ciphertext.length > MAX_CIPHERTEXT_BYTES) {
      throw new RelayError(
        413,
        "payload_too_large",
        `Ciphertext is ${ciphertext.length} bytes; the limit is ${MAX_CIPHERTEXT_BYTES}.`,
      );
    }

    let channel = await getChannel(channelId);
    if (!channel) channel = await ensureChannel(channelId, caller);
    await requireMembership(channel, caller);
    // Posting to an open channel joins its member list, so the
    // channel shows up in the poster's GET /v1/channels.
    if (channel.open) await addMember(channelId, caller, caller);

    const result = await postMessage(channelId, caller, clientMsgId, ciphertext);
    return NextResponse.json(
      { channelId, seq: result.seq, duplicate: result.duplicate },
      { status: result.duplicate ? 200 : 201 },
    );
  } catch (err) {
    return fail(err);
  }
}

// GET /v1/channels/:id/messages?after=<seq>&limit=<n> — pull in
// sequence order. Member-only on private channels; any registered
// key on open ones. An open channel that has never been posted to
// reads as an empty list; a private one that does not exist is a 404.
export async function GET(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  try {
    const channelId = decodeURIComponent(params.id);
    validateChannelId(channelId);
    const { pubkey: caller } = await prelude(req);

    const url = new URL(req.url);
    const afterRaw = url.searchParams.get("after");
    const after = afterRaw === null ? 0 : Number(afterRaw);
    if (!Number.isInteger(after) || after < 0) {
      throw badRequest("bad_request", "after must be a non-negative integer seq.");
    }
    const limitRaw = url.searchParams.get("limit");
    let limit = limitRaw === null ? 200 : Number(limitRaw);
    if (!Number.isInteger(limit) || limit < 1) {
      throw badRequest("bad_request", "limit must be a positive integer.");
    }
    if (limit > 500) limit = 500;

    const channel = await getChannel(channelId);
    if (!channel) {
      if (channelId.startsWith("open:")) {
        return NextResponse.json({ channelId, messages: [], nextAfter: after });
      }
      throw new RelayError(404, "channel_not_found", "No such channel.");
    }
    await requireMembership(channel, caller);
    const messages = await getMessages(channelId, after, limit);
    const nextAfter = messages.length > 0 ? messages[messages.length - 1].seq : after;
    return NextResponse.json({ channelId, messages, nextAfter });
  } catch (err) {
    return fail(err);
  }
}
