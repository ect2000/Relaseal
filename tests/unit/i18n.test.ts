import { test } from "node:test";
import assert from "node:assert/strict";
import { translate } from "../../src/lib/i18n";

test("Spanish strings, English fallback and interpolation", () => {
  assert.equal(translate("es", "Settings"), "Ajustes");
  assert.equal(translate("en", "Settings"), "Settings");
  assert.equal(translate("es", "No such key"), "No such key");
  assert.equal(translate("es", "Your trial ends in {n} day(s).", { n: 3 }), "Tu prueba termina en 3 día(s).");
  assert.equal(translate("en", "Hello {who}", {}), "Hello {who}");
});
