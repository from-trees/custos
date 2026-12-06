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
export function loginForm(returnTo = "/", message = "", status = 200) {
  return page(
    "Sign in",
    `<p>Enter your email to receive a six-digit sign-in code.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/start">${hidden("return_to", returnTo)}
    <label>Email address<input name="email" type="email" autocomplete="email" required></label>
    <button>Send code</button></form>`,
    status,
  );
}
function verifyForm(key, message = "", status = 200, returnTo = "/") {
  return page(
    "Check your email",
    `<p>Enter the six-digit code within 10 minutes.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/verify">${hidden("challenge", key)}
    <label>Sign-in code<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
    <button>Sign in</button></form><a href="${escape(returnTo)}">Request another code</a>`,
    status,
  );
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
export async function start(store, env, request, form) {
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
  const mailbox =
    /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (email.length > 254 || email.indexOf("@") > 64 || !mailbox.test(email))
    return loginForm(to, "Enter a valid email address.", 400);
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM)
    reject("temporarily_unavailable", 503);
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
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json",
        "Idempotency-Key": key,
      },
      body: JSON.stringify({
        from: env.EMAIL_FROM,
        to: [email],
        subject: "Your From Trees sign-in code",
        text: `Your Custos sign-in code is ${code}. It expires in 10 minutes. If you did not request this code, you can ignore this email.`,
      }),
      signal: AbortSignal.timeout(10000),
    });
    delivered = response.ok;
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
  return verifyForm(challenge, "", 200, to);
}
export async function verify(store, form) {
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
    store.sql.exec(
      "INSERT INTO users(sub,email) VALUES (?,?) ON CONFLICT(email) DO NOTHING",
      crypto.randomUUID(),
      row.email,
    );
    store.sql.exec(
      "INSERT INTO sessions(key,sub,issued,expires,resume) SELECT ?,sub,?,?,? FROM users WHERE email=?",
      session,
      time,
      time + SESSION_SECONDS,
      row.return_to,
      row.email,
    );
    return row.return_to;
  });
  if (!to)
    return verifyForm(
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
  const grants = store.sql
    .exec(
      "SELECT id,client,resource,scope FROM grants WHERE sub=? AND used=1 AND expires>? ORDER BY rowid DESC",
      session.sub,
      now(),
    )
    .toArray();
  const rows = grants
    .map(
      (
        g,
      ) => `<section><strong>${escape(reg.clients.get(g.client)?.name ?? g.client)}</strong>
    <p>${escape(reg.resources.get(g.resource)?.name ?? "Custos identity")} · ${escape(g.scope)}</p>
    <form method="post" action="/connections/revoke">${hidden("grant", g.id)}<button class="secondary">Revoke access</button></form></section>`,
    )
    .join("");
  return page(
    "Your account",
    `<p>Signed in as ${escape(session.email)}</p><h2>Connections</h2>${rows || "<p>No active connections.</p>"}
    <form method="post" action="/logout"><button>Sign out</button></form>`,
  );
}
