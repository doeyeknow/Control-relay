import { NextRequest, NextResponse } from "next/server";
import { isValidPubkey } from "@/lib/auth";
import { RelayError, badRequest } from "@/lib/http";
import { fail, parseJson, prelude } from "@/lib/route-helpers";
import {
  addMember,
  ensureChannel,
  getChannel,
  isMember,
  isOpenChannelId,
  validateChannelId,
} from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST /v1/channels/:id/members — add a member pubkey to a private
// channel. Signed by an existing member; when the channel does not
// exist yet, the signer creates it (creator) and may make the first
// adds. Open channels have no member gate: adding is a 400.
export async function POST(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  try {
    const channelId = decodeURIComponent(params.id);
    validateChannelId(channelId);
    if (isOpenChannelId(channelId)) {
      throw badRequest(
        "open_channel",
        "Open channels are public by design — there is no member list to add to.",
      );
    }
    const { pubkey: caller, rawBody } = await prelude(req);
    const body = parseJson(rawBody);
    const member = body.pubkey;
    if (typeof member !== "string" || !isValidPubkey(member)) {
      throw badRequest(
        "invalid_pubkey",
        "Body must carry pubkey: base64url (no padding) of the raw 32-byte Ed25519 public key to add.",
      );
    }
    let channel = await getChannel(channelId);
    if (!channel) {
      channel = await ensureChannel(channelId, caller);
    } else if (!(await isMember(channelId, caller))) {
      throw new RelayError(
        403,
        "not_a_member",
        "Only an existing member may add members to this channel.",
      );
    }
    const added = await addMember(channelId, member, caller);
    return NextResponse.json(
      { channelId, member, added },
      { status: added ? 201 : 200 },
    );
  } catch (err) {
    return fail(err);
  }
}
