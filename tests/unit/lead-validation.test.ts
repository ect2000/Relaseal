import test from "node:test";
import assert from "node:assert/strict";
import { leadSchema, productUrl } from "../../src/lib/lead-validation";
const valid = {
  name: "Test Person",
  email: "TEST@example.com",
  company: "Example Test",
  product_url: "https://example.com/product",
  product_type: "Developer tool",
  source: "pilot",
  privacy_acknowledged: true,
};
test("valid lead is normalized and unknown fields are stripped", () => {
  const r = leadSchema.parse({ ...valid, admin: true });
  assert.equal(r.email, "test@example.com");
  assert.equal("admin" in r, false);
});
test("required fields, consent, source and sizes are enforced", () => {
  for (const x of [
    { name: "" },
    { email: "bad" },
    { company: "" },
    { product_type: "invalid" },
    { privacy_acknowledged: false },
    { source: "arbitrary" },
    { message: "x".repeat(4001) },
    { website: "spam" },
  ])
    assert.equal(leadSchema.safeParse({ ...valid, ...x }).success, false);
});
test("only public-looking HTTP URLs without credentials are accepted", () => {
  for (const u of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "https://user:pass@example.com",
    "http://localhost",
    "http://127.0.0.1",
    "invalid",
    "https://example.com/" + "a".repeat(2050),
  ])
    assert.equal(productUrl.safeParse(u).success, false, u);
  for (const u of ["https://example.com", "http://example.org/tool"])
    assert.equal(productUrl.safeParse(u).success, true, u);
});
test("UTM attribution is bounded and scanner source is accepted", () => {
  assert.equal(
    leadSchema.safeParse({
      ...valid,
      source: "scanner",
      utm_source: "outbound",
      referrer: "https://example.org",
    }).success,
    true,
  );
  assert.equal(
    leadSchema.safeParse({ ...valid, utm_source: "x".repeat(201) }).success,
    false,
  );
});
