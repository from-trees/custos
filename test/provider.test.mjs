import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { isoCBOR } from "@simplewebauthn/server/helpers";

const issuer = "https://custos.example";
const resource = "https://app.example/workspaces/oak/mcp";
const other = "https://app.example/workspaces/elm/mcp";
const callback = "https://client.example/callback";
const hash = (value) => createHash("sha256").update(value).digest("base64url");
const random = () => randomBytes(32).toString("base64url");
const agent = "https://chatgpt.com/oauth/client.json";
const agentCallback = "https://chatgpt.com/connector_platform_oauth_redirect";
const basic = (id, pass) =>
  "Basic " + Buffer.from(id + ":" + pass).toString("base64");
const rpSecret = random(),
  inspectorSecret = random(),
  otherSecret = random();
const mailbox = new Map();
let workspaceAllows = true;
const merge = {subject: "10000000-0000-4000-8000-000000000001",
  current: "existing-owner@example.test", primary: "new-primary@example.test",
  alias: "retired-duplicate@example.test"};
let runtime;
before(async () => {
  const { privateKey } = await generateKeyPair("RS256", { extractable: true });
  const key = { ...(await exportJWK(privateKey)), kid: "fixture" };
  const registry = {
    clients: [
      {
        id: "site",
        name: "Site",
        redirectUris: [callback],
        identity: true,
        secretHash: hash(rpSecret),
        resources: [],
      },
      {
        id: "second-site",
        name: "Second site",
        redirectUris: ["https://second.example/callback"],
        identity: true,
        secretHash: hash(random()),
        resources: [],
      },
      {
        id: agent,
        name: "MCP agent",
        redirectUris: [agentCallback],
        identity: false,
        resources: [resource, other],
      },
    ],
    resources: [
      {
        uri: resource,
        name: "Oak workspace",
        scopes: ["jobs:read"],
        policyBinding: "POLICY_APP",
        introspectionId: "oak",
        secretHash: hash(inspectorSecret),
      },
      {
        uri: other,
        name: "Elm workspace",
        scopes: ["jobs:read"],
        policyBinding: "POLICY_APP",
        introspectionId: "elm",
        secretHash: hash(otherSecret),
      },
    ],
  };
  // The fixture advances the Worker clock without introducing a clock override in production.
  runtime = new Miniflare(
    convertV4MiniflareOptions({
      modules: [
        {
          type: "ESModule",
          path: "fixture.mjs",
          contents: `
      import worker, { Identity as Provider } from "./provider.mjs";
      const clock = Date.now.bind(Date);
      export class Identity extends Provider {
        constructor(ctx, env) {
          super(ctx, env);
          if (!this.row("SELECT sub FROM users WHERE sub=?", ${JSON.stringify(merge.subject)}))
            this.sql.exec("INSERT INTO users(sub,email) VALUES (?,?)", ${JSON.stringify(merge.subject)}, ${JSON.stringify(merge.current)});
        }
        fetch(request) {
          const offset = Number(request.headers.get("X-Fixture-Offset") || 0);
          Date.now = () => clock() + offset*1000;
          return super.fetch(request);
        }
      }
      export default worker;`,
        },
        {
          type: "ESModule",
          path: "provider.mjs",
          contents: await readFile("dist/index.js", "utf8"),
        },
      ],
      compatibilityDate: "2026-05-01",
      durableObjects: { IDENTITY: { className: "Identity", useSQLite: true } },
      bindings: {
        ISSUER: issuer,
        PROVISIONING_EMAIL_DOMAIN: "example.test",
        RELEASE: { tag: "fixture-revision" },
        REGISTRY: JSON.stringify(registry),
        EMAIL_MERGE: JSON.stringify(merge),
        SIGNING_JWK: JSON.stringify(key),
      },
      serviceBindings: {
        SIGN_IN_MAIL: async (request) => {
          if (request.url === "https://mail.internal/ready")
            return new Response(null, { status: 204 });
          assert.equal(request.url, "https://mail.internal/codes");
          assert.equal(request.headers.has("Authorization"), false);
          const { to, code, requestId } = await request.json();
          assert.match(requestId, /^[A-Za-z0-9_-]{43}$/);
          if (to === "unavailable@example.test")
            return new Response(null, { status: 503 });
          mailbox.set(to, code);
          return new Response(null, { status: 204 });
        },
        POLICY_APP: async (request) => {
          const ask = await request.json();
          assert.equal(ask.issuer, issuer);
          assert.ok(ask.subject);
          assert.equal(ask.client_id, agent);
          return Response.json({
            allowed:
              workspaceAllows &&
              ask.resource === resource &&
              ask.scopes.join(" ") === "jobs:read",
          });
        },
      },
    }),
  );
});
after(async () => {
  await runtime?.dispose();
});
const get = (path, headers = {}) =>
  runtime.dispatchFetch(issuer + path, { headers, redirect: "manual" });
const post = (path, body, headers = {}) =>
  runtime.dispatchFetch(issuer + path, {
    method: "POST",
    body: new URLSearchParams(body).toString(),
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: issuer,
      ...headers,
    },
  });
function field(html, name) {
  return new RegExp('name="' + name + '" value="([^"]*)"')
    .exec(html)?.[1]
    ?.replaceAll("&amp;", "&");
}
async function start(email, to = "/") {
  const res = await post("/login/start", { email, return_to: to });
  assert.equal(res.status, 200);
  const html = await res.text(),
    code = mailbox.get(email.toLowerCase());
  assert.ok(code);
  assert.ok(!html.includes("code is " + code));
  return { challenge: field(html, "challenge"), code };
}
async function login(email, to = "/") {
  const res = await post("/login/verify", await start(email, to));
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), to);
  const cookie = res.headers.get("set-cookie");
  assert.match(
    cookie,
    /^__Host-custos-session=.*; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=604800$/,
  );
  return { Cookie: cookie.split(";")[0] };
}
function authorization(identity, extra = {}) {
  const verifier = random();
  const params = new URLSearchParams({
    client_id: identity ? "site" : agent,
    redirect_uri: identity ? callback : agentCallback,
    response_type: "code",
    state: random(),
    code_challenge: hash(verifier),
    code_challenge_method: "S256",
    ...(identity
      ? { scope: "openid email", nonce: random() }
      : { scope: "jobs:read", resource }),
    ...extra,
  });
  return { verifier, params, path: "/authorize?" + params };
}
async function consent(req, cookies, decision = "allow") {
  const page = await get(req.path, cookies);
  assert.equal(page.status, 200);
  const ticket = field(await page.text(), "ticket");
  assert.ok(ticket);
  const response = await post("/authorize", { ticket, decision }, cookies);
  assert.equal(response.status, 303);
  const url = new URL(response.headers.get("location"));
  assert.equal(url.searchParams.get("iss"), issuer);
  assert.equal(url.searchParams.get("state"), req.params.get("state"));
  assert.equal(url.origin + url.pathname, req.params.get("redirect_uri"));
  return url.searchParams;
}
function redemption(req, code) {
  return {
    code,
    grant_type: "authorization_code",
    client_id: req.params.get("client_id"),
    redirect_uri: req.params.get("redirect_uri"),
    code_verifier: req.verifier,
    ...(req.params.has("resource")
      ? { resource: req.params.get("resource") }
      : {}),
  };
}
const inspect = (token, elm = false) =>
  post(
    "/introspect",
    { token },
    {
      Authorization: elm
        ? basic("elm", otherSecret)
        : basic("oak", inspectorSecret),
    },
  ).then((r) => r.json());
async function remembered(req, cookies) {
  const response = await get(req.path, cookies);
  assert.equal(response.status, 303);
  const location = new URL(response.headers.get("location"));
  assert.equal(
    location.origin + location.pathname,
    req.params.get("redirect_uri"),
  );
  assert.equal(location.searchParams.get("state"), req.params.get("state"));
  return location.searchParams;
}
async function connect(cookies, authorize = consent) {
  const req = authorization(false),
    code = (await authorize(req, cookies)).get("code");
  const res = await post("/token", redemption(req, code));
  assert.equal(res.status, 200);
  return res.json();
}

test("discovery publishes a consistent OIDC and OAuth issuer, with only public signing material", async () => {
  assert.equal((await get("/ready")).status, 204);
  const discovery = await get("/.well-known/openid-configuration");
  assert.equal(discovery.headers.get("X-Custos-Revision"), "fixture-revision");
  const oidc = await discovery.json();
  assert.deepEqual(
    oidc,
    await (await get("/.well-known/oauth-authorization-server")).json(),
  );
  assert.equal(oidc.issuer, issuer);
  assert.equal(oidc.jwks_uri, issuer + "/jwks");
  assert.deepEqual(oidc.code_challenge_methods_supported, ["S256"]);
  const { keys } = await (await get("/jwks")).json();
  assert.deepEqual(Object.keys(keys[0]).sort(), [
    "alg",
    "e",
    "kid",
    "kty",
    "n",
    "use",
  ]);
  assert.equal(
    (await runtime.dispatchFetch("https://wrong.example/jwks")).status,
    404,
  );
});
test("emailed code is single-use, expires, and is attempt- and resend-limited", async () => {
  const email = "limits@example.test",
    form = await start(email);
  assert.equal((await post("/login/start", { email })).status, 429);
  const wrong = form.code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 5; i++)
    assert.equal(
      (await post("/login/verify", { ...form, code: wrong })).status,
      401,
    );
  assert.equal((await post("/login/verify", form)).status, 401);
  const old = await start("expired@example.test");
  assert.equal(
    (await post("/login/verify", old, { "X-Fixture-Offset": "601" })).status,
    401,
  );
  const once = await start("once@example.test");
  const raced = await Promise.all([
    post("/login/verify", once),
    post("/login/verify", once),
  ]);
  assert.deepEqual(raced.map((r) => r.status).sort(), [303, 401]);
  assert.equal(
    (await post("/login/start", { email: "unavailable@example.test" })).status,
    503,
  );
});
test("browser actions require same-origin posts, seven-day session is absolute, and logout revokes it", async () => {
  const cookies = await login("person@example.test");
  assert.match(
    await (await get("/", { ...cookies, "X-Fixture-Offset": "604790" })).text(),
    /Your account/,
  );
  assert.match(
    await (await get("/", { ...cookies, "X-Fixture-Offset": "604801" })).text(),
    /Send code/,
  );
  assert.equal(
    (
      await post(
        "/logout",
        {},
        { ...cookies, Origin: "https://elsewhere.example" },
      )
    ).status,
    403,
  );
  assert.match(await (await get("/", cookies)).text(), /Your account/);
  assert.equal((await post("/logout", {}, cookies)).status, 303);
  assert.match(await (await get("/", cookies)).text(), /Send code/);
});
test("an OIDC app completes login, validates RS256 ID token, nonce, audience, and verified userinfo", async () => {
  const req = authorization(true);
  const first = await get(req.path);
  assert.equal(first.headers.get("Referrer-Policy"), "same-origin");
  assert.equal(field(await first.text(), "return_to"), req.path);
  const cookies = await login("Identity@example.test", req.path);
  const code = (await consent(req, cookies)).get("code");
  const form = redemption(req, code),
    headers = { Authorization: basic("site", rpSecret) };
  assert.equal((await post("/token", form)).status, 401);
  assert.equal(
    (await post("/token", { ...form, code_verifier: random() }, headers))
      .status,
    400,
  );
  const res = await post("/token", form, headers),
    token = await res.json();
  assert.equal(res.status, 200);
  const jwks = createLocalJWKSet(await (await get("/jwks")).json());
  const { payload } = await jwtVerify(token.id_token, jwks, {
    issuer,
    audience: "site",
    algorithms: ["RS256"],
  });
  assert.equal(payload.nonce, req.params.get("nonce"));
  assert.equal(payload.email_verified, true);
  assert.equal(payload.email, "identity@example.test");
  assert.ok(payload.auth_time);
  assert.ok(payload.sub);
  const bearer = { Authorization: "Bearer " + token.access_token };
  assert.deepEqual(await (await get("/userinfo", bearer)).json(), {
    sub: payload.sub,
    email: payload.email,
    email_verified: true,
  });
  assert.equal(token.refresh_token, undefined);
  assert.deepEqual(await inspect(token.access_token), { active: false });
  const reduced = authorization(true, { scope: "openid" });
  const reducedForm = redemption(
    reduced,
    (await remembered(reduced, cookies)).get("code"),
  );
  const minimal = await (await post("/token", reducedForm, headers)).json();
  assert.deepEqual(
    await (
      await get("/userinfo", {
        Authorization: "Bearer " + minimal.access_token,
      })
    ).json(),
    { sub: payload.sub },
  );
  assert.equal((await post("/token", form, headers)).status, 400);
  assert.equal((await get("/userinfo", bearer)).status, 401);
});
test("agent grants bind client, resource and scopes; refresh rotates and reuse revokes the family", async () => {
  const cookies = await login("delegator@example.test"),
    token = await connect(cookies);
  const entry = await inspect(token.access_token);
  assert.equal(entry.active, true);
  assert.equal(entry.aud, resource);
  assert.equal(entry.scope, "jobs:read");
  assert.equal(entry.client_id, agent);
  assert.notEqual(entry.sub, entry.delegated_by);
  assert.ok(entry.delegated_by);
  assert.deepEqual(await inspect(token.access_token, true), { active: false });
  assert.deepEqual(await inspect(token.refresh_token), { active: false });
  assert.equal(
    (await get("/userinfo", { Authorization: "Bearer " + token.access_token }))
      .status,
    401,
  );
  const form = {
    grant_type: "refresh_token",
    client_id: agent,
    refresh_token: token.refresh_token,
  };
  assert.equal(
    (await post("/token", { ...form, resource: other })).status,
    400,
  );
  assert.equal(
    (await post("/token", { ...form, scope: "jobs:write" })).status,
    400,
  );
  const next = await (await post("/token", form)).json();
  assert.notEqual(next.refresh_token, token.refresh_token);
  assert.equal((await inspect(next.access_token)).sub, entry.sub);
  assert.equal((await post("/token", form)).status, 400);
  assert.deepEqual(await inspect(next.access_token), { active: false });
  assert.equal(
    (await post("/token", { ...form, refresh_token: next.refresh_token }))
      .status,
    400,
  );
});
test("subject and client revocation take effect at resource introspection", async () => {
  const a = await login("owner@example.test"),
    b = await login("other@example.test"),
    first = await connect(a);
  const { sub } = await inspect(first.access_token);
  await post("/connections/revoke", { grant: sub }, b);
  assert.equal((await inspect(first.access_token)).active, true);
  await post("/connections/revoke", { grant: sub }, a);
  assert.equal((await inspect(first.access_token)).active, false);
  const second = await connect(a);
  await post("/revoke", { client_id: agent, token: second.refresh_token });
  assert.equal((await inspect(second.access_token)).active, false);
});
test("authorization restricts callbacks, scopes, resources and PKCE; consent belongs to one session", async () => {
  const a = await login("consent@example.test"),
    b = await login("another@example.test");
  const req = authorization(false);
  for (const fields of [
    { resource: "https://unregistered.example/mcp" },
    { scope: "jobs:write" },
    { code_challenge_method: "plain" },
  ]) {
    const res = await get(authorization(false, fields).path, a);
    assert.ok(new URL(res.headers.get("location")).searchParams.get("error"));
  }
  const unsafe = await get(
    authorization(false, { redirect_uri: "https://elsewhere.example/" }).path,
    a,
  );
  assert.equal(unsafe.status, 400);
  assert.equal(unsafe.headers.get("location"), null);
  assert.equal(
    (await consent(authorization(false, { resource: other }), a)).get("error"),
    "access_denied",
  );
  assert.equal((await consent(req, a, "deny")).get("error"), "access_denied");
  const ticket = field(await (await get(req.path, a)).text(), "ticket");
  assert.equal(
    (await post("/authorize", { ticket, decision: "allow" }, b)).status,
    400,
  );
  assert.equal(
    (await post("/authorize", { ticket, decision: "allow" }, a)).status,
    303,
  );
  assert.equal(
    (await post("/authorize", { ticket, decision: "allow" }, a)).status,
    400,
  );
});

test("short access tokens, authorization codes and rotating agent grants keep independent absolute expirations", async () => {
  const cookies = await login("lifetime@example.test");
  const req = authorization(false);
  const code = (await consent(req, cookies)).get("code");
  assert.equal(
    (await post("/token", redemption(req, code), { "X-Fixture-Offset": "301" }))
      .status,
    400,
  );
  const token = await connect(cookies, remembered);
  const inspectAt = async (seconds) =>
    (
      await post(
        "/introspect",
        { token: token.access_token },
        {
          Authorization: basic("oak", inspectorSecret),
          "X-Fixture-Offset": String(seconds),
        },
      )
    ).json();
  assert.equal((await inspectAt(3601)).active, false);
  const grant = {
    grant_type: "refresh_token",
    client_id: agent,
    refresh_token: token.refresh_token,
  };
  const last = await (
    await post("/token", grant, { "X-Fixture-Offset": String(30 * 86400 - 20) })
  ).json();
  assert.ok(last.expires_in > 0 && last.expires_in <= 20);
  assert.equal(
    (
      await post(
        "/token",
        { ...grant, refresh_token: last.refresh_token },
        { "X-Fixture-Offset": String(30 * 86400 + 1) },
      )
    ).status,
    400,
  );
});

test("forced reauthentication resumes once and silent requests prompt no user interaction", async () => {
  const cookies = await login("reauth@example.test");
  const req = authorization(true, { prompt: "login" });
  assert.equal(
    field(await (await get(req.path, cookies)).text(), "return_to"),
    req.path,
  );
  const fresh = await login("fresh@example.test", req.path);
  assert.ok((await consent(req, fresh)).get("code"));
  assert.equal(
    field(await (await get(req.path, fresh)).text(), "return_to"),
    req.path,
  );
  const silent = authorization(true, { prompt: "none" });
  for (const [headers, error] of [
    [{}, "login_required"],
    [cookies, "consent_required"],
  ]) {
    const reply = await get(silent.path, headers);
    assert.equal(
      new URL(reply.headers.get("Location")).searchParams.get("error"),
      error,
    );
  }
});

test("approval survives sessions, is limited to the app and scopes, and can be withdrawn", async () => {
  const email = "remember@example.test";
  const cookies = await login(email);
  const minimal = authorization(true, { scope: "openid" });
  await consent(minimal, cookies);
  const separateClient = authorization(true, {
    client_id: "second-site",
    redirect_uri: "https://second.example/callback",
    scope: "openid",
    prompt: "none",
  });
  assert.equal(
    (await remembered(separateClient, cookies)).get("error"),
    "consent_required",
  );
  const expanded = authorization(true);
  assert.equal(
    (await consent(expanded, cookies, "deny")).get("error"),
    "access_denied",
  );
  assert.equal(
    (await remembered(authorization(true, { prompt: "none" }), cookies)).get(
      "error",
    ),
    "consent_required",
  );
  await consent(expanded, cookies);
  await post("/logout", {}, cookies);
  const req = authorization(true, { scope: "email openid" });
  const started = await post(
    "/login/start",
    { email, return_to: req.path },
    { "X-Fixture-Offset": "604801" },
  );
  assert.equal(started.status, 200);
  assert.ok(
    started.headers
      .get("Content-Security-Policy")
      .includes("form-action 'self' " + new URL(callback).origin),
  );
  const resumed = await post(
    "/login/verify",
    {
      challenge: field(await started.text(), "challenge"),
      code: mailbox.get(email),
    },
    { "X-Fixture-Offset": "604801" },
  );
  assert.equal(resumed.headers.get("Location"), req.path);
  const session = {
    Cookie: resumed.headers.get("Set-Cookie").split(";")[0],
    "X-Fixture-Offset": "604801",
  };
  assert.ok((await remembered(req, session)).get("code"));
  assert.ok(
    (await remembered(authorization(true, { prompt: "none" }), session)).get(
      "code",
    ),
  );
  assert.ok(
    field(
      await (
        await get(authorization(true, { prompt: "consent" }).path, session)
      ).text(),
      "ticket",
    ),
  );
  const connections = await (await get("/", session)).text();
  assert.equal(connections.match(/>Revoke access</g).length, 1);
  await post(
    "/connections/revoke",
    { client: "site", resource: issuer + "/userinfo" },
    session,
  );
  assert.equal(
    (await remembered(authorization(true, { prompt: "none" }), session)).get(
      "error",
    ),
    "consent_required",
  );
  assert.ok(field(await (await get(req.path, session)).text(), "ticket"));
});

test("remembered delegation rechecks workspace policy and account revocation covers every token family", async () => {
  const cookies = await login("returning-agent@example.test");
  const first = await connect(cookies);
  const second = await connect(cookies, remembered);
  const isolated = authorization(false, { resource: other, prompt: "none" });
  assert.equal(
    (await remembered(isolated, cookies)).get("error"),
    "consent_required",
  );
  const otherApp = authorization(true, { prompt: "none" });
  assert.equal(
    (await remembered(otherApp, cookies)).get("error"),
    "consent_required",
  );
  const otherUser = await login("different-delegator@example.test");
  assert.equal(
    (await remembered(authorization(false, { prompt: "none" }), otherUser)).get(
      "error",
    ),
    "consent_required",
  );
  workspaceAllows = false;
  try {
    assert.equal(
      (await remembered(authorization(false), cookies)).get("error"),
      "access_denied",
    );
  } finally {
    workspaceAllows = true;
  }
  await post("/connections/revoke", { client: agent, resource }, cookies);
  assert.deepEqual(await inspect(first.access_token), { active: false });
  assert.deepEqual(await inspect(second.access_token), { active: false });
  assert.ok(
    field(
      await (await get(authorization(false).path, cookies)).text(),
      "ticket",
    ),
  );
});

test("verifying the new primary preserves the subject and consent, and retires the duplicate", async () => {
  const current = await login(merge.current);
  const duplicate = await login(merge.alias);
  async function token(session, authorize) {
    const req = authorization(true);
    const code = (await authorize(req, session)).get("code");
    assert.ok(code);
    const result = await post("/token", redemption(req, code), {Authorization: basic("site", rpSecret)});
    assert.equal(result.status, 200);
    return (await result.json()).access_token;
  }
  const currentToken = await token(current, consent);
  const newCode = await start(merge.primary);
  const wrongCode = newCode.code === "000000" ? "000001" : "000000";
  assert.equal((await post("/login/verify", {...newCode, code: wrongCode})).status, 401);
  async function info(value) {
    return get("/userinfo", {Authorization: "Bearer " + value});
  }
  assert.equal((await (await info(currentToken)).json()).email, merge.current);
  assert.match(await (await get("/", duplicate)).text(), /Your account/);

  const duplicateToken = await token(duplicate, consent);
  assert.equal((await post("/login/verify", newCode)).status, 409);
  assert.equal((await info(duplicateToken)).status, 200);
  assert.equal((await post("/connections/revoke", {client:"site",resource:issuer + "/userinfo"}, duplicate)).status, 303);

  const verified = await post("/login/verify", newCode);
  assert.equal(verified.status, 303);
  const primary = {Cookie: verified.headers.get("set-cookie").split(";")[0]};
  assert.match(await (await get("/", duplicate)).text(), /Send code/);

  const clock = {"X-Fixture-Offset": "61"};
  async function signInAgain(address) {
    const start = await post("/login/start", {email: address}, clock);
    assert.equal(start.status, 200);
    const verified = await post("/login/verify", {challenge: field(await start.text(), "challenge"), code: mailbox.get(address)}, clock);
    assert.equal(verified.status, 303);
    return {Cookie: verified.headers.get("set-cookie").split(";")[0]};
  }
  const tokens = [currentToken];
  for (const browser of [primary, await signInAgain(merge.current), await signInAgain(merge.alias), await signInAgain(merge.primary)]) {
    tokens.push(await token(browser, remembered));
  }
  for (const value of tokens) {
    assert.deepEqual(await (await info(value)).json(), {sub:merge.subject, email:merge.primary, email_verified:true});
  }
});

test("an authorization request can prefill the email without verifying it", async () => {
  const form = await get(authorization(true, { login_hint: "Hint@Example.test" }).path);
  assert.equal(form.status, 200);
  assert.match(await form.text(), /value="hint@example\.test"/);
  assert.equal(mailbox.has("hint@example.test"), false);
  const invalid = await get(authorization(true, { login_hint: 'invalid" onclick="x' }).path);
  assert.doesNotMatch(await invalid.text(), /onclick=/);
});

test("enrolled passkeys sign in without email and resume the original OAuth request", async () => {
  const enrollmentRequest = authorization(true, { prompt: "login" });
  const initial = await get(enrollmentRequest.path);
  const loginPage = await initial.text();
  assert.match(loginPage, /id="email-login" hidden/);
  assert.match(loginPage, /src="\/passkeys.js"/);
  assert.match(initial.headers.get("Content-Security-Policy"), /connect-src 'self'/);

  const email = "passkey-owner@example.test";
  const code = await start(email, enrollmentRequest.path);
  const failed = await post("/login/verify", {
    ...code, code: code.code === "000000" ? "000001" : "000000", enroll_passkey: "yes",
  });
  assert.equal(failed.status, 401);
  assert.equal(failed.headers.get("Set-Cookie"), null);
  assert.doesNotMatch(await failed.text(), /id="passkey-enrollment"/);

  const enrolled = await post("/login/verify", { ...code, enroll_passkey: "yes" });
  assert.equal(enrolled.status, 200);
  const emailCookie = { Cookie: enrolled.headers.get("Set-Cookie").split(";")[0] };
  const html = await enrolled.text();
  assert.match(html, /Continue without a passkey/);
  assert.equal(/Max-Age=(\d+)/.exec(enrolled.headers.get("Set-Cookie"))[1], "604800");
  const options = JSON.parse(/data-options="([^"]+)"/.exec(html)[1].replaceAll("&quot;", '"'));
  assert.equal(options.authenticatorSelection.residentKey, "required");
  assert.equal(options.authenticatorSelection.userVerification, "required");

  const platform = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { x, y } = platform.publicKey.export({ format: "jwk" });
  const credentialId = randomBytes(32), id = credentialId.toString("base64url");
  const publicKey = isoCBOR.encode(new Map([
    [1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(Buffer.from(x, "base64url"))],
    [-3, new Uint8Array(Buffer.from(y, "base64url"))],
  ]));
  const authData = (flags, counter) => {
    const data = Buffer.alloc(37);
    createHash("sha256").update(new URL(issuer).hostname).digest().copy(data);
    data[32] = flags;
    data.writeUInt32BE(counter, 33);
    return data;
  };
  const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: issuer }));
  const attestation = isoCBOR.encode(new Map([
    ["fmt", "none"], ["attStmt", new Map()],
    ["authData", new Uint8Array(Buffer.concat([
      authData(0x45, 0), Buffer.alloc(16), Buffer.of(0, credentialId.length), credentialId, publicKey,
    ]))],
  ]));
  const registration = { credential: JSON.stringify({
    id, rawId: id, type: "public-key", clientExtensionResults: {},
    response: {
      clientDataJSON: clientData("webauthn.create", options.challenge).toString("base64url"),
      attestationObject: Buffer.from(attestation).toString("base64url"),
    },
  }) };
  assert.equal((await post("/passkeys/register", registration)).status, 401);
  assert.equal((await post("/passkeys/register", registration, await login("other-passkey-session@example.test"))).status, 401);
  assert.equal((await post("/passkeys/register", registration, emailCookie)).status, 200);
  assert.equal((await post("/passkeys/register", registration, emailCookie)).status, 401);
  const originalCode = (await consent(enrollmentRequest, emailCookie)).get("code");
  const redeemed = await post("/token", redemption(enrollmentRequest, originalCode), {
    Authorization: basic("site", rpSecret),
  });
  assert.equal(redeemed.status, 200);
  const { id_token: originalIdToken } = await redeemed.json();

  const req = authorization(true, { prompt: "login" });
  assert.equal((await post("/passkeys/start", { return_to: "//other.example" })).status, 400);
  assert.equal((await post("/passkeys/start", { return_to: req.path }, { Origin: "https://other.example" })).status, 403);
  async function attempt(flags, counter) {
    const res = await post("/passkeys/start", { return_to: req.path });
    assert.equal(res.status, 200);
    const { challenge, allowCredentials, userVerification } = await res.json();
    assert.ok(!allowCredentials?.length);
    assert.equal(userVerification, "required");
    const data = authData(flags, counter);
    const client = clientData("webauthn.get", challenge);
    return {
      cookie: { Cookie: res.headers.get("Set-Cookie").split(";")[0] },
      form: { credential: JSON.stringify({
        id, rawId: id, type: "public-key", clientExtensionResults: {},
        response: {
          clientDataJSON: client.toString("base64url"),
          authenticatorData: data.toString("base64url"),
          userHandle: options.user.id,
          signature: sign("sha256", Buffer.concat([data, createHash("sha256").update(client).digest()]), platform.privateKey).toString("base64url"),
        },
      }) },
    };
  }
  const withoutVerification = await attempt(0x01, 1);
  assert.equal((await post("/passkeys/verify", withoutVerification.form, withoutVerification.cookie)).status, 401);
  const { form, cookie } = await attempt(0x05, 1);
  assert.equal((await post("/passkeys/verify", form)).status, 401);
  const signed = await post("/passkeys/verify", form, cookie);
  assert.equal(signed.status, 200);
  assert.deepEqual(await signed.json(), { returnTo: req.path });
  assert.match(signed.headers.get("Set-Cookie"), /Max-Age=604800$/);
  assert.equal((await post("/passkeys/verify", form, cookie)).status, 401);

  const signedCookie = { Cookie: signed.headers.get("Set-Cookie").split(";")[0] };
  const authorize = (await remembered(req, signedCookie)).get("code");
  const tokens = await post("/token", redemption(req, authorize), {
    Authorization: basic("site", rpSecret),
  });
  assert.equal(tokens.status, 200);
  const { id_token: passkeyIdToken } = await tokens.json();
  const signingKeys = createLocalJWKSet(await (await get("/jwks")).json());
  const identity = async (token) => (await jwtVerify(token, signingKeys, { issuer, audience: "site" })).payload;
  const profile = await identity(passkeyIdToken);
  assert.equal(profile.sub, (await identity(originalIdToken)).sub);
  assert.equal(profile.email, email);
  assert.equal(profile.nonce, req.params.get("nonce"));
});

test("profile verifies a backup email and delivers fallback sign-in for the same account", async () => {
  const primary = "profile-primary@example.test";
  const backup = "profile-backup@example.test";
  const owner = await login(primary, "/profile");
  const otherAccount = await login("profile-other@example.test");
  const accountBefore = await (await get("/", owner)).text();
  const sub = /Account ID <code>([^<]+)/.exec(accountBefore)?.[1];
  assert.ok(sub);
  assert.match(accountBefore, /href="\/profile">Profile/);
  assert.match(await (await get("/profile", owner)).text(), /No backup email set/);
  assert.equal((await post("/profile/backup/start", { email: backup })).status, 401);
  assert.equal((await post("/profile/backup/start", { email: backup }, {
    ...owner, Origin: "https://another.example",
  })).status, 403);
  assert.equal((await post("/profile/backup/start", { email: primary }, owner)).status, 400);
  assert.equal((await post("/profile/backup/start", { email: backup }, {
    ...owner, "X-Fixture-Offset": "901",
  })).status, 403);
  assert.match(await (await get("/profile?sign_in=1", owner)).text(), /name="return_to" value="\/profile"/);

  const pending = await post("/profile/backup/start", { email: backup.toUpperCase() }, owner);
  assert.equal(pending.status, 200);
  const challenge = field(await pending.text(), "challenge");
  assert.ok(challenge);
  const code = mailbox.get(backup);
  assert.ok(code);
  assert.equal((await post("/profile/backup/verify", { challenge, code }, otherAccount)).status, 401);
  const ignored = await post("/login/start", { email: primary, delivery: "backup" }, {
    "X-Fixture-Offset": "61",
  });
  assert.equal(ignored.status, 200);
  const ignoredHtml = await ignored.text();
  assert.ok(!ignoredHtml.includes(backup));
  assert.equal(mailbox.get(backup), code);
  assert.equal((await post("/login/verify", {
    challenge: field(ignoredHtml, "challenge"), code,
  }, { "X-Fixture-Offset": "61" })).status, 401);

  const wrong = code === "000000" ? "000001" : "000000";
  assert.equal((await post("/profile/backup/verify", { challenge, code: wrong }, owner)).status, 401);
  const verified = await post("/profile/backup/verify", { challenge, code }, owner);
  assert.equal(verified.status, 303);
  assert.equal(verified.headers.get("location"), "/profile");
  assert.equal((await post("/profile/backup/verify", { challenge, code }, owner)).status, 401);
  assert.match(await (await get("/profile", owner)).text(), /profile-backup@example\.test/);

  const requestBackup = (offset) => post("/login/start", {
    email: primary, delivery: "backup", return_to: "/profile",
  }, { "X-Fixture-Offset": String(offset) });
  const primaryCode = mailbox.get(primary);
  mailbox.delete(backup);
  const requested = await requestBackup(122);
  assert.equal(requested.status, 200);
  const html = await requested.text();
  assert.ok(!html.includes(backup));
  assert.equal(mailbox.get(primary), primaryCode);
  assert.match(mailbox.get(backup), /^\d{6}$/);
  const fallback = { challenge: field(html, "challenge"), code: mailbox.get(backup) };
  const session = await post("/login/verify", fallback, { "X-Fixture-Offset": "122" });
  assert.equal(session.status, 303);
  assert.equal(session.headers.get("location"), "/profile");
  const signedIn = { Cookie: session.headers.get("Set-Cookie").split(";")[0] };
  const accountAfter = await (await get("/", signedIn)).text();
  assert.ok(accountAfter.includes(primary));
  assert.ok(accountAfter.includes(sub));
  assert.ok(!accountAfter.includes(backup));

  const outstanding = await requestBackup(183);
  const invalidated = {
    challenge: field(await outstanding.text(), "challenge"), code: mailbox.get(backup),
  };
  assert.equal((await post("/profile/backup/remove", {}, owner)).status, 303);
  assert.equal((await post("/login/verify", invalidated, {
    "X-Fixture-Offset": "183",
  })).status, 401);
  assert.match(await (await get("/profile", owner)).text(), /No backup email set/);
});

test("workspace invitations are private, single-use, and gate access until setup", async () => {
  const mailboxName = "invited-staff@example.test";
  const namespace = await runtime.getDurableObjectNamespace("IDENTITY");
  const internal = async (workspace, method) => namespace.getByName("provider").fetch(
    new Request("https://custos.internal/invitations?" + new URLSearchParams({
      email: mailboxName, workspace,
    }), { method }),
  );
  assert.equal((await post("/invitations", { email: mailboxName })).status, 404);
  const started = await internal("ops-a", "POST");
  assert.equal(started.status, 201);
  const { link } = await started.json();
  const invite = new URL(link).searchParams.get("invite");
  assert.ok(invite);
  assert.equal((await internal("ops-b", "POST")).status, 409);
  assert.equal((await internal("ops-b", "DELETE")).status, 409);
  assert.equal((await get("/setup?invite=" + invite)).status, 200);
  const redeemed = await post("/setup", { invite });
  assert.equal(redeemed.status, 303);
  assert.equal(redeemed.headers.get("location"), "/setup/account");
  assert.equal((await post("/setup", { invite })).status, 410);
  assert.equal((await internal("ops-a", "DELETE")).status, 409);
  const status = await (await internal("ops-a", "GET")).json();
  assert.equal(status.state, "setup_required");
  assert.match(status.subject, /^[a-f0-9-]{36}$/);
  const cookie = { Cookie: redeemed.headers.get("Set-Cookie").split(";")[0] };
  assert.equal((await get("/setup/account", cookie)).headers.get("Location"), "/profile");
  assert.equal((await get(authorization(true).path, cookie)).headers.get("Location"), "/setup/account");
});
