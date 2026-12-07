import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import {
  releaseSecrets,
  secretNames,
} from "../infra/production/deploy-worker.mjs";
import { verifyRelease } from "../infra/production/verify-release.mjs";

test("first release initializes a signing identity and registry; repeat releases inherit secrets", () => {
  const first = releaseSecrets(new Set(), {});
  const key = JSON.parse(first.SIGNING_JWK);
  assert.ok(key.kid);
  assert.equal(
    createPrivateKey({ key, format: "jwk" }).asymmetricKeyDetails.modulusLength,
    3072,
  );
  assert.deepEqual(JSON.parse(first.REGISTRY), { clients: [], resources: [] });
  const names = new Set(Object.keys(first));
  assert.deepEqual(releaseSecrets(names, {}), {});
  assert.deepEqual(Object.keys(first).sort(), ["REGISTRY", "SIGNING_JWK"]);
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
  const issuer = "https://signin.from-trees.com",
    sha = "a".repeat(40);
  const { SIGNING_JWK } = releaseSecrets(new Set(), {});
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
    if (url.pathname === "/ready") return new Response(null, { status: 204 });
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

test("Métis enrollment adds scoped registrations while preserving existing apps", async () => {
  const { registry } = await import("../src/registry.js");
  const previous = { clients: [{ id: "existing", name: "Existing", identity: true,
    redirectUris: ["https://existing.example/callback"], resources: [] }], resources: [] };
  const registration = { webHash: "a".repeat(43), inspectorHash: "b".repeat(43),
    chatgptRedirectUris: ["https://chatgpt.com/connector_platform_oauth_redirect"] };
  const settings = { CUSTOS_METIS_REGISTRATION: JSON.stringify(registration) };
  const names = new Set(["SIGNING_JWK", "REGISTRY"]);
  const updates = releaseSecrets(names, settings);
  assert.deepEqual(Object.keys(updates), ["METIS_REGISTRATION"]);
  const combined = registry({ REGISTRY: JSON.stringify(previous), ...updates });
  assert.deepEqual(combined.clients.get("existing"), previous.clients[0]);
  assert.deepEqual(combined.clients.get("metis-web").resources, []);
  const agent = combined.clients.get("metis-chatgpt");
  assert.equal(agent.identity, false);
  const resource = combined.resources.get(agent.resources[0]);
  assert.equal(resource.policyBinding, "POLICY_METIS");
  assert.deepEqual(resource.scopes, ["metis:operate"]);
  for (const invalid of [{webHash:registration.inspectorHash}, {chatgptRedirectUris:["https://chatgpt.com/connector/oauth/*"]},
    {chatgptRedirectUris:["https://other.test/callback"]}]) {
    assert.throws(() => releaseSecrets(names, {CUSTOS_METIS_REGISTRATION:JSON.stringify({...registration,...invalid})}));
  }
});

test("FTOPS enrolls a confidential identity client without replacing the existing registry", async () => {
  const { registry } = await import("../src/registry.js");
  const existing = new Set(["REGISTRY", "SIGNING_JWK"]);
  const base = JSON.stringify({ clients: [{ id: "previous", name: "Previous", identity: true,
    redirectUris: ["https://previous.example/callback"], resources: [] }], resources: [] });
  const digest = "d".repeat(43);
  const secrets = releaseSecrets(existing, { CUSTOS_FTOPS_CLIENT_SECRET_HASH: digest });
  assert.deepEqual(secrets, { FTOPS_CLIENT_SECRET_HASH: digest });
  const registration = registry({ REGISTRY: base, ...secrets });
  assert.ok(registration.clients.has("previous"));
  assert.deepEqual(registration.clients.get("ftops-web"), {
    id: "ftops-web", name: "FTOPS", identity: true, resources: [],
    redirectUris: ["https://ops.from-trees.com/auth/callback/custos"], secretHash: digest,
  });
  assert.throws(() => releaseSecrets(existing, { CUSTOS_FTOPS_CLIENT_SECRET_HASH: "invalid" }));
});

test("Cabinitron and FTOPS can be enrolled without replacing one another", async () => {
  const { registry } = await import("../src/registry.js");
  const existing = new Set(["REGISTRY", "SIGNING_JWK"]);
  const base = '{"clients":[],"resources":[]}';
  const secrets = releaseSecrets(existing, {
    CUSTOS_FTOPS_CLIENT_SECRET_HASH: "f".repeat(43),
    CUSTOS_CABINITRON_CLIENT_SECRET_HASH: "c".repeat(43),
  });
  const { clients } = registry({ REGISTRY: base, ...secrets });
  assert.ok(clients.has("ftops-web"));
  assert.deepEqual(clients.get("cabinitron-web"), {
    id: "cabinitron-web", name: "Cabinitron", identity: true, resources: [],
    redirectUris: ["https://cabinitron.com/api/auth/oidc/callback"], secretHash: "c".repeat(43),
  });
  assert.throws(() => releaseSecrets(existing, { CUSTOS_CABINITRON_CLIENT_SECRET_HASH: "invalid" }));
});

test("production email explorer registration adds an exact public PKCE client", async () => {
  const { registry } = await import("../src/registry.js");
  const previous = { id: "existing", name: "Existing", identity: true,
    redirectUris: ["https://existing.example/callback"], resources: [] };
  const env = { REGISTRY: JSON.stringify({ clients: [previous], resources: [] }) };
  assert.equal(registry(env).clients.has("email-explorer-web"), false);
  const { clients, resources } = registry({ ...env, ISSUER: "https://signin.from-trees.com" });
  assert.deepEqual(clients.get("existing"), previous);
  assert.deepEqual(clients.get("email-explorer-web"), {
    id: "email-explorer-web",
    name: "From Trees Webmail",
    identity: true,
    redirectUris: [
      "https://ee.from-trees.com/api/v1/auth/custos/callback",
      "https://mail.from-trees.com/api/v1/auth/custos/callback",
    ],
    resources: [],
  });
  assert.equal(resources.size, 0);
});
