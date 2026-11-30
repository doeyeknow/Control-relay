import { NextRequest, NextResponse } from "next/server";
import { dbConfigured, ensureSchema } from "@/lib/db";
import { purgeExpiredMessages } from "@/lib/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// POST or GET /api/cron/purge — delete messages older than 30 days.
// (GET exists because Vercel Cron invokes with GET; both run the
// same guarded handler.)
// Guard follows the legal app's cron pattern: when CRON_SECRET is
// set, the caller must present it as a Bearer token (the Vercel Cron
// convention); when unset the route still runs — it only deletes
// expired ciphertext, never anything younger.
export async function GET(req: NextRequest) {
  return runPurge(req);
}

export async function POST(req: NextRequest) {
  return runPurge(req);
}

async function runPurge(req: NextRequest) {
  const secret = process.env.CRON_SECRET;
  if (secret) {
    const auth = req.headers.get("authorization") || "";
    if (auth !== `Bearer ${secret}`) {
      return NextResponse.json({ error: "unauthorized" }, { status: 401 });
    }
  }
  if (!dbConfigured()) {
    return NextResponse.json(
      { error: "not_configured", message: "No database — nothing to purge." },
      { status: 503 },
    );
  }
  try {
    await ensureSchema();
    const deleted = await purgeExpiredMessages();
    return NextResponse.json({ ok: true, deleted });
  } catch {
    return NextResponse.json({ error: "unavailable" }, { status: 503 });
  }
}
