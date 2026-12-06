import { mergeVerifiedEmail, validMailbox } from "./email-merge.js";
import {
  digest,
  emailCode,
  escape,
  hidden,
  now,
  page,
  redirect,
  reject,
  secret,
  SESSION_SECONDS,
  sessionKey,
  setCookie,
} from "./http.js";

export async function currentSession(store, request) {
  return store.row(
    "SELECT s.*,u.email FROM sessions s JOIN users u ON u.sub=s.sub WHERE s.key=? AND s.expires>?",
    await sessionKey(request),
    now(),
  );
}
export function loginForm(returnTo = "/", message = "", status = 200, hint = "") {
  const normalized = hint.trim().toLowerCase();
  const email = validMailbox(normalized) ? normalized : "";
  return page(
    "Sign in",
    `<p>Enter your email to receive a six-digit sign-in code.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/start">${hidden("return_to", returnTo)}
    <label>Email address<input name="email" type="email" autocomplete="email" value="${escape(email)}" required></label>
    <button>Send code</button></form>`,
    status,
  );
}
function verifyForm(reg, key, message = "", status = 200, returnTo = "/") {
  const response = page(
    "Check your email",
    `<p>Enter the six-digit code within 10 minutes.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/verify">${hidden("challenge", key)}
    <label>Sign-in code<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
    <button>Sign in</button></form><a href="${escape(returnTo)}">Request another code</a>`,
    status,
  );
  // A remembered approval can redirect straight from code verification to the app.
  const params = new URL(returnTo, "https://custos.invalid").searchParams;
  const callback = params.get("redirect_uri");
  if (reg.clients.get(params.get("client_id"))?.redirectUris.includes(callback))
    response.headers.set("X-Consent-Redirect-Origin", new URL(callback).origin);
  return response;
}
function limited(store, key, max, duration, time) {
  return !store.row(
    `INSERT INTO limits (key,count,expires) VALUES (?,1,?)
    ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires<=? THEN 1 ELSE count+1 END,
    expires=CASE WHEN expires<=? THEN excluded.expires ELSE expires END
    WHERE expires<=? OR count<? RETURNING count`,
    key,
    time + duration,
    time,
    time,
    time,
    max,
  );
}
export async function start(store, env, request, form, reg) {
  const email = (form.email || "").trim().toLowerCase();
  const to = form.return_to ?? "/";
  // Only a same-origin authorization request may be resumed after verification.
  const u = new URL(to, env.ISSUER);
  if (
    u.origin !== env.ISSUER ||
    u.href !== env.ISSUER + to ||
    (to !== "/" && u.pathname !== "/authorize") ||
    u.hash
  )
    reject("invalid_request");
  if (!validMailbox(email))
    return loginForm(to, "Enter a valid email address.", 400);
  if (!env.SIGN_IN_MAIL) reject("temporarily_unavailable", 503);
  const time = now(),
    challenge = secret(),
    code = emailCode();
  const [key, proof, ipKey, emailKey] = await Promise.all([
    digest(challenge),
    digest(challenge + ":" + code),
    digest("ip:" + (request.headers.get("CF-Connecting-IP") || "unknown")),
    digest("email:" + email),
  ]);
  if (
    limited(store, ipKey, 20, 600, time) ||
    limited(store, emailKey, 1, 60, time)
  )
    return loginForm(to, "Please wait before requesting another code.", 429);
  store.sql.exec(
    "INSERT OR REPLACE INTO challenges(key,email,proof,return_to,issued,expires) VALUES(?,?,?,?,?,?)",
    key,
    email,
    proof,
    to,
    time,
    time + 600,
  );
  let delivered = false;
  try {
    const response = await env.SIGN_IN_MAIL.fetch(
      "https://mail.internal/codes",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to: email, code, requestId: key }),
        signal: AbortSignal.timeout(12000),
      },
    );
    delivered = response.status === 204;
  } catch {
    /* return a retryable message without logging email or provider details */
  }
  if (!delivered) {
    store.sql.exec("DELETE FROM challenges WHERE key=?", key);
    return loginForm(
      to,
      "Email delivery is unavailable. Try again in a minute.",
      503,
    );
  }
  return verifyForm(reg, challenge, "", 200, to);
}
export async function verify(store, form, reg, emailMerge) {
  if (
    !/^[\w-]{43}$/.test(form.challenge ?? "") ||
    !/^\d{6}$/.test(form.code ?? "")
  )
    reject("invalid_request");
  const token = secret();
  const [key, proof, session] = await Promise.all([
    digest(form.challenge),
    digest(form.challenge + ":" + form.code),
    digest(token),
  ]);
  const time = now();
  const to = store.transaction(() => {
    const row = store.row(
      `UPDATE challenges SET attempts=attempts+1 WHERE key=? AND expires>? AND attempts<5 RETURNING *`,
      key,
      time,
    );
    if (!row || row.proof !== proof) return null;
    store.sql.exec("DELETE FROM challenges WHERE key=?", key);
    mergeVerifiedEmail(store, emailMerge, row.email);
    const linked = store.row("SELECT sub FROM login_aliases WHERE email=?", row.email);
    if (!linked) {
      store.sql.exec(
        "INSERT INTO users(sub,email) VALUES (?,?) ON CONFLICT(email) DO NOTHING",
        crypto.randomUUID(),
        row.email,
      );
    }
    const sub = linked?.sub ?? store.row("SELECT sub FROM users WHERE email=?", row.email).sub;
    store.sql.exec(
      "INSERT INTO sessions(key,sub,issued,expires,resume) VALUES (?,?,?,?,?)",
      session, sub, time, time + SESSION_SECONDS, row.return_to,
    );
    return row.return_to;
  });
  if (!to)
    return verifyForm(
      reg,
      form.challenge,
      "This code is incorrect, expired, or already used.",
      401,
      store.row("SELECT return_to FROM challenges WHERE key=?", key)
        ?.return_to || "/",
    );
  return redirect(to, { "Set-Cookie": setCookie(token, SESSION_SECONDS) });
}
export function account(store, session, reg) {
  if (!session) return loginForm();
  const approvals = store.sql
    .exec(
      `SELECT client,resource,group_concat(scope,' ') AS scope FROM approvals
     WHERE sub=? GROUP BY client,resource ORDER BY client,resource`,
      session.sub,
    )
    .toArray();
  const rows = approvals
    .map(
      (g) =>
        `<section><strong>${escape(reg.clients.get(g.client)?.name ?? g.client)}</strong>
    <p>${escape(reg.resources.get(g.resource)?.name ?? "Custos identity")} · ${escape(g.scope)}</p>
    <form method="post" action="/connections/revoke">${hidden("client", g.client)}${hidden("resource", g.resource)}
    <button class="secondary">Revoke access</button></form></section>`,
    )
    .join("");
  const aliases = store.sql.exec("SELECT email FROM login_aliases WHERE sub=? ORDER BY email", session.sub).toArray();
  const otherAddresses = aliases.length ? `<p>Other sign-in addresses: ${aliases.map(row => escape(row.email)).join(", ")}</p>` : "";
  return page(
    "Your account",
    `<p>Signed in as ${escape(session.email)}</p>${otherAddresses}<p>Account ID <code>${escape(session.sub)}</code></p><h2>Connections</h2>${rows || "<p>No active connections.</p>"}
    <form method="post" action="/logout"><button>Sign out</button></form>`,
  );
}
