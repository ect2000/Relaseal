import "server-only";
import { eq } from "drizzle-orm";
import { systemDb } from "../db/client";
import { users } from "../db/schema";
import { appSecret } from "../env";
import { open, seal } from "../crypto";
import { hashRecoveryCode, newRecoveryCodes, newTotpSecret, otpauthUri, verifyTotp } from "./totp";
import { ServiceError } from "../services/core";
import { log } from "../log";

/** Starts enrollment: stores a pending secret (encrypted) and returns it for the authenticator app. */
export async function startMfaEnrollment(user: { id: string; email: string }) {
  const secret = newTotpSecret();
  await systemDb().update(users).set({ totpPendingEnc: seal(secret, appSecret()) }).where(eq(users.id, user.id));
  return { secret, uri: otpauthUri(secret, user.email) };
}

/** Confirms enrollment with a valid code; returns one-time recovery codes. */
export async function confirmMfaEnrollment(userId: string, code: string) {
  const [u] = await systemDb().select().from(users).where(eq(users.id, userId));
  if (!u?.totpPendingEnc) throw new ServiceError("Start enrollment first.");
  const secret = open(u.totpPendingEnc, appSecret());
  const step = verifyTotp(secret, code.trim());
  if (step === null) throw new ServiceError("That code is not valid. Check the time on your device and try again.");
  const { codes, hashes } = newRecoveryCodes();
  await systemDb()
    .update(users)
    .set({ totpSecretEnc: u.totpPendingEnc, totpPendingEnc: null, totpEnabledAt: new Date(), totpLastStep: step, recoveryCodeHashes: hashes })
    .where(eq(users.id, userId));
  log.info("auth.mfa_enabled", { userId });
  return codes;
}

export async function disableMfa(userId: string, code: string) {
  if (!(await verifySecondFactor(userId, code))) throw new ServiceError("That code is not valid.");
  await systemDb().update(users).set({ totpSecretEnc: null, totpPendingEnc: null, totpEnabledAt: null, totpLastStep: null, recoveryCodeHashes: [] }).where(eq(users.id, userId));
  log.info("auth.mfa_disabled", { userId });
}

/** Accepts a current TOTP code (no replay) or consumes a recovery code. */
export async function verifySecondFactor(userId: string, code: string): Promise<boolean> {
  return systemDb().transaction(async (tx) => {
    const [u] = await tx.select().from(users).where(eq(users.id, userId)).for("update");
    if (!u?.totpSecretEnc) return false;
    const step = verifyTotp(open(u.totpSecretEnc, appSecret()), code.trim(), Date.now(), u.totpLastStep ?? null);
    if (step !== null) {
      await tx.update(users).set({ totpLastStep: step }).where(eq(users.id, userId));
      return true;
    }
    const h = hashRecoveryCode(code);
    if (u.recoveryCodeHashes.includes(h)) {
      await tx.update(users).set({ recoveryCodeHashes: u.recoveryCodeHashes.filter((x) => x !== h) }).where(eq(users.id, userId));
      log.warn("auth.recovery_code_used", { userId, remaining: u.recoveryCodeHashes.length - 1 });
      return true;
    }
    return false;
  });
}
