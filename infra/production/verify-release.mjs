import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { createPublicKey } from "node:crypto";

const issuer = "https://signin.from-trees.com";
export async function verifyRelease(sha, request = fetch) {
  const read = async (path, status = 200) => {
    const response = await request(issuer + path, {
      redirect: "error",
      signal: AbortSignal.timeout(12000),
    });
    assert.equal(response.status, status);
    return response;
  };
  for (const path of [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
  ]) {
    const response = await read(path);
    assert.equal(response.headers.get("X-Custos-Revision"), sha);
    const metadata = await response.json();
    assert.equal(metadata.issuer, issuer);
    for (const [key, url] of Object.entries({
      authorization_endpoint: "/authorize",
      token_endpoint: "/token",
      jwks_uri: "/jwks",
    }))
      assert.equal(metadata[key], issuer + url);
    assert.ok(metadata.code_challenge_methods_supported.includes("S256"));
  }
  const { keys } = await (await read("/jwks")).json();
  assert.ok(keys.length > 0);
  for (const key of keys) {
    assert.ok(key.kid && key.alg === "RS256" && !Object.hasOwn(key, "d"));
    createPublicKey({ key, format: "jwk" });
  }
  await read("/ready", 204);
  assert.match(await (await read("/")).text(), /action="\/login\/start"/);
}

if (import.meta.main) {
  const sha = process.env.GITHUB_SHA;
  assert.match(sha || "", /^[a-f0-9]{40}$/);
  for (let attempt = 1; ; attempt++) {
    try {
      await verifyRelease(sha);
      break;
    } catch {
      if (attempt === 30)
        throw Error(
          "Custos release could not be verified at " + issuer + " for " + sha,
        );
      await sleep(10000);
    }
  }
  console.log(
    `Verified ${issuer}, both discovery documents, public keys and sign-in page for ${sha}.`,
  );
}
