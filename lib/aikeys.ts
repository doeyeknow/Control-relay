// Shared AI key pool: users contribute provider API keys that
// power module builds for everyone. Keys are AES-256-GCM
// encrypted at rest, never returned to clients, and released
// only to the module builder with its bearer secret.
import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "crypto";
import { query } from "@/lib/db";

export const PROVIDERS = ["openai", "xai", "perplexity", "anthropic", "meta", "google"] as const;
export type Provider = (typeof PROVIDERS)[number];

function encKey(): Buffer {
  const raw = process.env.AIKEYS_ENCRYPTION_KEY || "";
  const buf = Buffer.from(raw, "base64");
  if (buf.length !== 32) throw new Error("aikeys encryption not configured");
  return buf;
}

export function aikeysConfigured(): boolean {
  try { encKey(); return Boolean(process.env.AIKEYS_BUILDER_SECRET); } catch { return false; }
}

export function builderAuthorized(req: Request): boolean {
  const secret = process.env.AIKEYS_BUILDER_SECRET || "";
  const given = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (!secret || !given) return false;
  const a = Buffer.from(secret), b = Buffer.from(given);
  return a.length === b.length && timingSafeEqual(a, b);
}

function sha(s: string): string { return createHash("sha256").update(s).digest("hex"); }

export async function addKey(provider: Provider, key: string) {
  const fp = sha(provider + ":" + key);
  const existing = await query<{ id: string }>(
    `SELECT id FROM ai_keys WHERE fingerprint = $1 AND revoked_at IS NULL`, [fp]);
  if (existing.length) return { id: existing[0].id, duplicate: true as const };
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", encKey(), iv);
  const ct = Buffer.concat([cipher.update(key, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const revokeToken = randomBytes(24).toString("base64url");
  const rows = await query<{ id: string }>(
    `INSERT INTO ai_keys (provider, fingerprint, iv, ciphertext, tag, revoke_hash)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
    [provider, fp, iv, ct, tag, sha(revokeToken)]);
  return { id: rows[0].id, revokeToken, duplicate: false as const };
}

export async function revokeKey(id: string, revokeToken: string): Promise<boolean> {
  const rows = await query<{ id: string }>(
    `UPDATE ai_keys SET revoked_at = now() WHERE id = $1 AND revoke_hash = $2 AND revoked_at IS NULL RETURNING id`,
    [id, sha(revokeToken)]);
  return rows.length > 0;
}

export async function poolKeys(): Promise<{ id: string; provider: string; key: string }[]> {
  const rows = await query<{ id: string; provider: string; iv: Buffer; ciphertext: Buffer; tag: Buffer }>(
    `SELECT id, provider, iv, ciphertext, tag FROM ai_keys
     WHERE revoked_at IS NULL AND disabled_at IS NULL ORDER BY created_at`);
  const out: { id: string; provider: string; key: string }[] = [];
  for (const r of rows) {
    try {
      const decipher = createDecipheriv("aes-256-gcm", encKey(), r.iv);
      decipher.setAuthTag(r.tag);
      const key = Buffer.concat([decipher.update(r.ciphertext), decipher.final()]).toString("utf8");
      out.push({ id: r.id, provider: r.provider, key });
    } catch { /* skip undecryptable row */ }
  }
  return out;
}

export async function reportKey(id: string, ok: boolean): Promise<void> {
  if (ok) {
    await query(`UPDATE ai_keys SET failures = 0 WHERE id = $1`, [id]);
  } else {
    await query(
      `UPDATE ai_keys SET failures = failures + 1,
         disabled_at = CASE WHEN failures + 1 >= 3 THEN now() ELSE disabled_at END
       WHERE id = $1`, [id]);
  }
}
