import { setupPath, setupRequired } from "./provisioning.js";
import {
  GRANT_SECONDS,
  digest,
  escape,
  hidden,
  now,
  page,
  Problem,
  redirect,
  reject,
  secret,
  unique,
} from "./http.js";
import { currentSession, loginForm } from "./login.js";

function callback(uri, state, issuer, fields) {
  const target = new URL(uri);
  for (const [k, v] of Object.entries({ ...fields, state, iss: issuer }))
    target.searchParams.set(k, v);
  return redirect(target);
}
function authorization(params, client, reg, env) {
  if (params.response_type !== "code") reject("unsupported_response_type");
  if (
    (params.response_mode && params.response_mode !== "query") ||
    !params.state ||
    params.state.length > 1024 ||
    (params.nonce || "").length > 1024 ||
    params.code_challenge_method !== "S256" ||
    !/^[\w-]{43}$/.test(params.code_challenge || "") ||
    ["request", "request_uri", "claims"].some((k) =>
      Object.hasOwn(params, k),
    ) ||
    (params.max_age !== undefined && !/^\d{1,10}$/.test(params.max_age)) ||
    (params.prompt && !["login", "consent", "none"].includes(params.prompt))
  )
    reject("invalid_request");
  const scopes = [...new Set((params.scope || "").split(" ").filter(Boolean))];
  if (!scopes.length) reject("invalid_scope");
  if (scopes.includes("openid")) {
    if (!client.identity || scopes.some((s) => s !== "openid" && s !== "email"))
      reject("invalid_scope");
    if (params.resource && params.resource !== env.ISSUER + "/userinfo")
      reject("invalid_target");
    return {
      scope: scopes.join(" "),
      resource: env.ISSUER + "/userinfo",
      identity: true,
    };
  }
  const resource = reg.resources.get(params.resource);
  if (!resource || !client.resources.includes(resource.uri))
    reject("invalid_target");
  if (scopes.some((s) => !resource.scopes.includes(s))) reject("invalid_scope");
  return { scope: scopes.join(" "), resource: resource.uri, identity: false };
}
export async function authorize(store, request, env, reg, raw, decision) {
  const session = await currentSession(store, request);
  if (decision) {
    if (!session) reject("login_required", 401);
    const saved = store.row(
      "DELETE FROM consents WHERE key=? AND session=? AND expires>? RETURNING request",
      await digest(decision.ticket || ""),
      session.key,
      now(),
    );
    if (!saved) reject("invalid_request");
    raw = saved.request;
  }
  const params = unique(new URLSearchParams(raw));
  const client = reg.clients.get(params.client_id);
  if (!client || !client.redirectUris.includes(params.redirect_uri))
    reject("invalid_request");
  const reply = (fields) =>
    callback(params.redirect_uri, params.state || "", env.ISSUER, fields);
  let auth;
  try {
    auth = authorization(params, client, reg, env);
  } catch (error) {
    if (error instanceof Problem) return reply({ error: error.message });
    throw error;
  }
  if (session && setupRequired(store, session.sub))
    return params.prompt === "none" ? reply({ error: "interaction_required" }) : redirect(setupPath);
  const returnTo = "/authorize?" + raw;
  const fresh =
    !decision &&
    session &&
    !!store.row(
      "UPDATE sessions SET resume='' WHERE key=? AND resume=? RETURNING key",
      session.key,
      returnTo,
    );
  const reauthenticate =
    !decision &&
    !fresh &&
    (params.prompt === "login" ||
      (params.max_age !== undefined &&
        (!session || now() - session.issued >= Number(params.max_age))));
  if (!session || reauthenticate) {
    return params.prompt === "none"
      ? reply({ error: "login_required" })
      : loginForm(returnTo, "", 200, params.login_hint);
  }
  const target = [session.sub, client.id, auth.resource];
  const scopes = auth.scope.split(" ");
  function approved() {
    const saved = new Set(
      store.sql
        .exec(
          "SELECT scope FROM approvals WHERE sub=? AND client=? AND resource=?",
          ...target,
        )
        .toArray()
        .map((row) => row.scope),
    );
    return scopes.every((scope) => saved.has(scope));
  }
  if (!decision && (params.prompt === "consent" || !approved())) {
    if (params.prompt === "none") return reply({ error: "consent_required" });
    const resourceName = auth.identity
      ? "your Custos identity"
      : reg.resources.get(auth.resource).name;
    const details = auth.identity
      ? auth.scope.includes("email")
        ? "Your account ID and verified email address"
        : "Your account ID"
      : auth.scope;
    const ticket = secret();
    store.sql.exec(
      "INSERT INTO consents(key,session,request,expires) VALUES(?,?,?,?)",
      await digest(ticket),
      session.key,
      raw,
      Math.min(session.expires, now() + 600),
    );
    const response = page(
      "Allow access?",
      `<p><strong>${escape(client.name)}</strong> requests access to ${escape(resourceName)} as ${escape(session.email)}.</p>
      <section><strong>Requested permissions</strong><p>${escape(details)}</p></section>
      <form method="post" action="/authorize">${hidden("ticket", ticket)}
      <button name="decision" value="allow">Allow</button><button class="secondary" name="decision" value="deny">Deny</button></form>`,
    );
    // Chromium checks the final destination of form redirects against form-action.
    response.headers.set(
      "X-Consent-Redirect-Origin",
      new URL(params.redirect_uri).origin,
    );
    return response;
  }
  if (decision?.decision === "deny") return reply({ error: "access_denied" });
  if (decision && decision.decision !== "allow") reject("invalid_request");
  if (!auth.identity) {
    const binding = env[reg.resources.get(auth.resource).policyBinding];
    if (!binding) return reply({ error: "temporarily_unavailable" });
    try {
      const response = await binding.fetch(
        "https://policy.internal/custos/delegation",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            issuer: env.ISSUER,
            subject: session.sub,
            client_id: client.id,
            resource: auth.resource,
            scopes: auth.scope.split(" "),
          }),
          signal: AbortSignal.timeout(5000),
          redirect: "manual",
        },
      );
      if (!response.ok) return reply({ error: "temporarily_unavailable" });
      if ((await response.json()).allowed !== true)
        return reply({ error: "access_denied" });
    } catch {
      return reply({ error: "temporarily_unavailable" });
    }
  }
  const code = secret(),
    key = await digest(code),
    time = now();
  return store.transaction(() => {
    if (
      !store.row(
        "SELECT 1 FROM sessions WHERE key=? AND expires>?",
        session.key,
        time,
      )
    )
      return reply({ error: "login_required" });
    // Recheck after the policy call and hashing, which can interleave with a revocation.
    if (!decision && !approved()) return reply({ error: "consent_required" });
    if (decision) {
      store.sql.exec(
        `INSERT OR IGNORE INTO approvals(sub,client,resource,scope)
        SELECT ?,?,?,value FROM json_each(?)`,
        ...target,
        JSON.stringify(scopes),
      );
    }
    const expires = auth.identity ? session.expires : time + GRANT_SECONDS;
    store.sql.exec(
      `INSERT INTO grants(id,sub,client,resource,scope,redirect,challenge,nonce,auth_time,code_key,code_expires,expires)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
      crypto.randomUUID(),
      session.sub,
      client.id,
      auth.resource,
      auth.scope,
      params.redirect_uri,
      params.code_challenge,
      params.nonce || "",
      session.issued,
      key,
      Math.min(time + 300, expires),
      expires,
    );
    return reply({ code });
  });
}
