import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import {
  releaseSecrets,
  secretNames,
} from "../infra/production/deploy-worker.mjs";
import { verifyRelease } from "../infra/production/verify-release.mjs";

test("first release initializes a signing identity and registry; repeat releases inherit secrets", () => {
  assert.throws(() => releaseSecrets(new Set(), {}), /RESEND_API_KEY/);
  const first = releaseSecrets(new Set(), { RESEND_API_KEY: "synthetic" });
  const key = JSON.parse(first.SIGNING_JWK);
  assert.ok(key.kid);
  assert.equal(
    createPrivateKey({ key, format: "jwk" }).asymmetricKeyDetails.modulusLength,
    3072,
  );
  assert.deepEqual(JSON.parse(first.REGISTRY), { clients: [], resources: [] });
  const names = new Set(Object.keys(first));
  assert.deepEqual(releaseSecrets(names, {}), {});
  assert.deepEqual(releaseSecrets(names, { RESEND_API_KEY: "replacement" }), {
    RESEND_API_KEY: "replacement",
  });
  assert.throws(() => releaseSecrets(names, { CUSTOS_REGISTRY: "{}" }));
});

test("secret discovery distinguishes a new Worker from missing API access", async () => {
  const api = (status, body) => async () => Response.json(body, { status });
  assert.deepEqual(
    await secretNames(
      "account",
      "fixture",
      api(404, { errors: [{ code: 10007 }] }),
    ),
    new Set(),
  );
  assert.deepEqual(
    await secretNames(
      "account",
      "fixture",
      api(200, { success: true, result: [{ name: "SIGNING_JWK" }] }),
    ),
    new Set(["SIGNING_JWK"]),
  );
  for (const status of [403, 404, 502])
    await assert.rejects(
      secretNames(
        "account",
        "fixture",
        api(status, { errors: [{ code: 42 }] }),
      ),
    );
});

test("release verification checks the live revision, issuer, keys and email sign-in page", async () => {
  const issuer = "https://auth.from-trees.com",
    sha = "a".repeat(40);
  const { SIGNING_JWK } = releaseSecrets(new Set(), {
    RESEND_API_KEY: "synthetic",
  });
  const privateKey = JSON.parse(SIGNING_JWK);
  const pub = createPublicKey(
    createPrivateKey({ key: privateKey, format: "jwk" }),
  ).export({ format: "jwk" });
  async function request(target) {
    const url = new URL(target);
    assert.equal(url.origin, issuer);
    if (url.pathname === "/jwks")
      return Response.json({
        keys: [{ ...pub, kid: privateKey.kid, alg: "RS256" }],
      });
    if (url.pathname === "/")
      return new Response('<form action="/login/start">');
    return Response.json(
      {
        issuer,
        authorization_endpoint: issuer + "/authorize",
        token_endpoint: issuer + "/token",
        jwks_uri: issuer + "/jwks",
        code_challenge_methods_supported: ["S256"],
      },
      { headers: { "X-Custos-Revision": sha } },
    );
  }
  await verifyRelease(sha, request);
  await assert.rejects(verifyRelease("old-release", request));
});
