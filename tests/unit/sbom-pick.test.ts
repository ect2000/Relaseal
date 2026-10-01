import { test } from "node:test";
import assert from "node:assert/strict";
import { pickSbomAsset } from "../../src/server/services/sbom";

const a = (name: string, sizeBytes = 1000) => ({ name, sizeBytes });

test("SBOM asset selection prefers a generic SBOM, then linux/amd64", () => {
  assert.equal(pickSbomAsset([a("trivy_0.74.0_Linux-64bit.tar.gz"), a("bom.json")], 1e6)?.name, "bom.json");
  assert.equal(
    pickSbomAsset([a("cosign-darwin-arm64_3.1.3.sbom.json"), a("cosign-linux-amd64_3.1.3_linux_amd64.sbom.json"), a("cosign.exe")], 1e6)?.name,
    "cosign-linux-amd64_3.1.3_linux_amd64.sbom.json",
  );
  assert.equal(pickSbomAsset([a("goreleaser_Linux_x86_64.tar.gz.sbom.json"), a("goreleaser_Darwin_all.tar.gz.sbom.json")], 1e6)?.name, "goreleaser_Linux_x86_64.tar.gz.sbom.json");
  assert.equal(pickSbomAsset([a("app.tar.gz"), a("checksums.txt")], 1e6), null);
  assert.equal(pickSbomAsset([a("bom.json", 2e6)], 1e6), null, "oversized SBOMs are skipped");
});
