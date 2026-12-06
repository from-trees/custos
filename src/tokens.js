import { digest, json, now, reject, secret } from "./http.js";
import { authenticateClient, authenticateResource } from "./registry.js";
import { idToken } from "./oidc.js";

function allowed(grant, client, reg, env) {
  if (grant.scope.split(" ").includes("openid"))
    return client.identity && grant.resource === env.ISSUER + "/userinfo";
  const resource = reg.resources.get(grant.resource);
  return (
    resource &&
    client.resources.includes(resource.uri) &&
    grant.scope.split(" ").every((s) => resource.scopes.includes(s))
  );
}
function active(store, key, kind) {
  return store.row(
    `SELECT g.*, t.expires AS token_exp FROM tokens t JOIN grants g ON g.id=t.grant_id
    WHERE t.key=? AND t.kind=? AND t.spent=0 AND t.expires>? AND g.expires>?`,
    key,
    kind,
    now(),
    now(),
  );
}
export async function exchange(store, request, env, reg, form) {
  const client = await authenticateClient(reg, request, form);
  const refresh = form.grant_type === "refresh_token";
  if (!refresh && form.grant_type !== "authorization_code")
    reject("unsupported_grant_type");
  const credential = refresh ? form.refresh_token : form.code;
  if (!/^[\w-]{43}$/.test(credential || "")) reject("invalid_grant");
  const key = await digest(credential);
  let grant;
  if (refresh) {
    grant = store.row(
      "SELECT g.* FROM tokens t JOIN grants g ON t.grant_id=g.id WHERE t.key=? AND t.kind='refresh'",
      key,
    );
  } else {
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(form.code_verifier || ""))
      reject("invalid_grant");
    const challenge = await digest(form.code_verifier);
    grant = store.row(
      "SELECT * FROM grants WHERE code_key=? AND redirect=? AND challenge=?",
      key,
      form.redirect_uri || "",
      challenge,
    );
  }
  if (
    !grant ||
    grant.client !== client.id ||
    grant.expires <= now() ||
    !allowed(grant, client, reg, env)
  )
    reject("invalid_grant");
  const identity = grant.scope.split(" ").includes("openid");
  if (
    (form.resource !== undefined && form.resource !== grant.resource) ||
    (!refresh && !identity && !form.resource)
  )
    reject("invalid_target");
  if (form.scope !== undefined && form.scope !== grant.scope)
    reject("invalid_scope");
  const accessToken = secret(),
    refreshToken = secret();
  const [accessKey, refreshKey] = await Promise.all([
    digest(accessToken),
    digest(refreshToken),
  ]);
  const signed = identity
    ? await idToken(
        env,
        grant,
        store.row("SELECT email FROM users WHERE sub=?", grant.sub).email,
      )
    : null;
  const time = now(),
    exp = Math.min(time + 3600, grant.expires);
  // Claim and mint together. A verified replay invalidates this connection, including its successor.
  const issued = store.transaction(() => {
    const current = store.row(
      "SELECT * FROM grants WHERE id=? AND expires>?",
      grant.id,
      time,
    );
    if (!current || (!refresh && current.code_expires <= time)) return false;
    const claimed = refresh
      ? store.row(
          "UPDATE tokens SET spent=1 WHERE key=? AND kind='refresh' AND spent=0 AND expires>? RETURNING key",
          key,
          time,
        )
      : store.row(
          "UPDATE grants SET used=1 WHERE id=? AND used=0 RETURNING id",
          grant.id,
        );
    if (!claimed) {
      store.sql.exec("DELETE FROM grants WHERE id=?", grant.id);
      return false;
    }
    store.sql.exec(
      "INSERT INTO tokens(key,grant_id,kind,expires) VALUES (?,?,'access',?)",
      accessKey,
      grant.id,
      exp,
    );
    if (!identity)
      store.sql.exec(
        "INSERT INTO tokens(key,grant_id,kind,expires) VALUES (?,?,'refresh',?)",
        refreshKey,
        grant.id,
        grant.expires,
      );
    return true;
  });
  if (!issued) reject("invalid_grant");
  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: exp - time,
    scope: grant.scope,
    ...(identity ? { id_token: signed } : { refresh_token: refreshToken }),
  });
}
export async function userinfo(store, request, env, reg) {
  const bearer = /^Bearer ([\w-]{43})$/i.exec(
    request.headers.get("Authorization") || "",
  );
  const grant = bearer && active(store, await digest(bearer[1]), "access");
  if (
    !grant ||
    grant.resource !== env.ISSUER + "/userinfo" ||
    !reg.clients.get(grant.client)?.identity ||
    !grant.scope.split(" ").includes("openid")
  )
    return json({ error: "invalid_token" }, 401, {
      "WWW-Authenticate": 'Bearer error="invalid_token"',
    });
  const claims = { sub: grant.sub };
  if (grant.scope.split(" ").includes("email"))
    Object.assign(claims, {
      email_verified: true,
      email: store.row("SELECT email FROM users WHERE sub=?", grant.sub).email,
    });
  return json(claims);
}
export async function introspect(store, request, env, reg, form) {
  const resource = await authenticateResource(reg, request);
  const grant = active(store, await digest(form.token || ""), "access");
  const client = grant && reg.clients.get(grant.client);
  if (
    !client ||
    grant.resource !== resource.uri ||
    !allowed(grant, client, reg, env)
  )
    return json({ active: false });
  return json({
    active: true,
    iss: env.ISSUER,
    aud: resource.uri,
    sub: grant.id,
    delegated_by: grant.sub,
    client_id: grant.client,
    scope: grant.scope,
    exp: grant.token_exp,
    token_type: "Bearer",
  });
}
export async function revoke(store, request, reg, form) {
  const client = await authenticateClient(reg, request, form);
  if (!form.token) reject("invalid_request");
  store.sql.exec(
    "DELETE FROM grants WHERE client=? AND id IN (SELECT grant_id FROM tokens WHERE key=?)",
    client.id,
    await digest(form.token),
  );
  return new Response(null, { status: 200 });
}
