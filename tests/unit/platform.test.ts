import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { isPublicAddress, validateWebhookUrl, signPayload } from "../../src/server/services/events";
import { seal, open } from "../../src/server/crypto";

test("SSRF guard: private, loopback, link-local, metadata and mapped addresses are rejected", () => {
  for (const a of ["127.0.0.1", "10.1.2.3", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1"])
    assert.equal(isPublicAddress(a), false, a);
  for (const a of ["93.184.215.14", "140.82.112.3", "2606:4700::6810:84e5"]) assert.equal(isPublicAddress(a), true, a);
  assert.equal(isPublicAddress("not-an-ip"), false);
});

test("webhook URL validation", () => {
  assert.equal(validateWebhookUrl("https://hooks.example.com/x").host, "hooks.example.com");
  for (const bad of ["http://example.com", "https://127.0.0.1/x", "https://[::1]/x", "https://localhost/x", "https://user:pw@example.com", "https://example.com:8443/x", "https://metadata.google.internal/", "ftp://x", "nonsense"])
    assert.throws(() => validateWebhookUrl(bad), Error, bad);
});

test("webhook signatures are HMAC-SHA256 over timestamp.body", () => {
  const sig = signPayload("whsec_test", "1700000000", '{"a":1}');
  assert.equal(sig, "v1=" + createHmac("sha256", "whsec_test").update('1700000000.{"a":1}').digest("hex"));
});

test("secret box round-trips and detects tampering / wrong key", () => {
  const box = seal("whsec_abc", "k".repeat(32));
  assert.equal(open(box, "k".repeat(32)), "whsec_abc");
  assert.throws(() => open(box, "x".repeat(32)));
  const parts = box.split(".");
  parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith("A") ? "BB" : "AA");
  assert.throws(() => open(parts.join("."), "k".repeat(32)));
});

test("TOTP matches RFC 6238 test vectors and rejects replays", async () => {
  const { hotp, verifyTotp, base32Encode, base32Decode, newRecoveryCodes, hashRecoveryCode } = await import("../../src/server/auth/totp");
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  assert.equal(base32Decode(secret).toString(), "12345678901234567890");
  // RFC 6238 Appendix B (SHA1), truncated to 6 digits.
  assert.equal(hotp(secret, Math.floor(59 / 30)), "287082");
  assert.equal(hotp(secret, Math.floor(1111111109 / 30)), "081804");
  assert.equal(hotp(secret, Math.floor(1234567890 / 30)), "005924");
  const now = 1234567890 * 1000;
  const step = verifyTotp(secret, "005924", now);
  assert.equal(step, Math.floor(1234567890 / 30));
  assert.equal(verifyTotp(secret, "005924", now, step), null, "same step cannot be reused");
  assert.equal(verifyTotp(secret, "000000", now), null);
  assert.equal(verifyTotp(secret, "12345", now), null);
  const { codes, hashes } = newRecoveryCodes();
  assert.equal(new Set(codes).size, 10);
  assert.equal(hashRecoveryCode(codes[0].toUpperCase()), hashes[0]);
});
