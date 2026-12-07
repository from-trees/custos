import { mergeVerifiedEmail, validMailbox } from "./email-merge.js";
import {
  digest,
  emailCode,
  escape,
  hidden,
  loginReturn,
  now,
  page,
  reject,
  secret,
} from "./http.js";

import { sendCode } from "./mail.js";
import { enrollmentPage, passkeyLogin, passkeyPage, reserveEnrollment } from "./passkeys.js";
import { recordSession, sessionHeaders, signedIn } from "./sessions.js";
import { emailReserved, setupRequired, setupPath } from "./provisioning.js";
import { limited } from "./storage.js";
export { currentSession } from "./sessions.js";

export function loginForm(returnTo = "/", message = "", status = 200, hint = "") {
  const normalized = hint.trim().toLowerCase();
  const email = validMailbox(normalized) ? normalized : "";
  const first = !message;
  const response = page(
    "Sign in",
    `${first ? passkeyLogin(returnTo) : ""}
    <div id="email-login"${first ? " hidden" : ""}>
    <p>Enter your email to receive a six-digit sign-in code.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/start">${hidden("return_to", returnTo)}
    <label>Email address<input name="email" type="email" autocomplete="email" value="${escape(email)}" required></label>
    <label><input type="checkbox" name="delivery" value="backup" aria-describedby="backup-help"> Send the code to my backup email</label>
    <small id="backup-help">Enter your primary email address to use your backup.</small>
    <button>Send code</button></form></div>`,
    status,
  );
  return first ? passkeyPage(response) : response;
}
function verifyForm(reg, key, message = "", status = 200, returnTo = "/", enroll = false) {
  const retry = returnTo === "/profile" ? "/profile?sign_in=1" : returnTo;
  const response = page(
    "Check your email",
    `<p>Enter the six-digit code within 10 minutes.</p>
    ${message ? "<p role=alert>" + escape(message) + "</p>" : ""}
    <form method="post" action="/login/verify">${hidden("challenge", key)}
    <label>Sign-in code<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
    <div class="passkey-choice"><strong>Sign in faster with a passkey</strong>
    <p>Next time, use your device unlock or security key to sign in.</p>
    <label><input type="checkbox" name="enroll_passkey" value="yes"${enroll ? " checked" : ""}> Set up a passkey after signing in</label></div>
    <button>Sign in</button></form><a href="${escape(retry)}">Request another code</a>`,
    status,
  );
  // A remembered approval can redirect straight from code verification to the app.
  const params = new URL(returnTo, "https://custos.invalid").searchParams;
  const callback = params.get("redirect_uri");
  if (reg.clients.get(params.get("client_id"))?.redirectUris.includes(callback))
    response.headers.set("X-Consent-Redirect-Origin", new URL(callback).origin);
  return response;
}
export async function start(store, env, request, form, reg) {
  const email = (form.email || "").trim().toLowerCase();
  const to = loginReturn(form.return_to ?? "/", env.ISSUER);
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
  const useBackup = form.delivery === "backup";
  const backup = useBackup && store.row(`SELECT b.sub,b.email FROM backup_emails b
    JOIN users u ON u.sub=b.sub WHERE u.email=? AND b.email<>u.email`, email);
  if (useBackup && !backup) return verifyForm(reg, challenge, "", 200, to);
  if (backup && limited(store, await digest("backup-delivery:" + backup.email), 3, 600, time))
    return verifyForm(reg, challenge, "", 200, to);
  const recorded = store.transaction(() => {
    if (backup && !store.row(`SELECT 1 FROM backup_emails b JOIN users u ON u.sub=b.sub
      WHERE b.sub=? AND b.email=? AND u.email=?`, backup.sub, backup.email, email)) return false;
    store.sql.exec(
      "INSERT OR REPLACE INTO challenges(key,email,proof,return_to,issued,expires) VALUES(?,?,?,?,?,?)",
      key, email, proof, to, time, time + 600,
    );
    if (backup)
      store.sql.exec("INSERT INTO backup_signins(key,sub,email) VALUES (?,?,?)", key, backup.sub, backup.email);
    return true;
  });
  if (!recorded) return verifyForm(reg, challenge, "", 200, to);
  if (!(await sendCode(env, backup ? backup.email : email, code, key))) {
    store.sql.exec("DELETE FROM challenges WHERE key=?", key);
    if (useBackup) return verifyForm(reg, challenge, "", 200, to);
    return loginForm(
      to,
      "Email delivery is unavailable. Try again in a minute.",
      503,
    );
  }
  return verifyForm(reg, challenge, "", 200, to);
}
export async function verify(store, env, form, reg) {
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
  const enrolled = form.enroll_passkey === "yes";
  const verified = store.transaction(() => {
    const row = store.row(
      `UPDATE challenges SET attempts=attempts+1 WHERE key=? AND expires>? AND attempts<5 RETURNING *`,
      key,
      time,
    );
    if (!row || row.proof !== proof) return null;
    const backup = store.row("SELECT sub,email FROM backup_signins WHERE key=?", key);
    store.sql.exec("DELETE FROM challenges WHERE key=?", key);
    if (!backup && emailReserved(store, row.email)) return null;
    if (!backup) mergeVerifiedEmail(store, env.EMAIL_MERGE, row.email);
    const linked = !backup && store.row("SELECT sub FROM login_aliases WHERE email=?", row.email);
    if (!backup && !linked) {
      store.sql.exec(
        "INSERT INTO users(sub,email) VALUES (?,?) ON CONFLICT(email) DO NOTHING",
        crypto.randomUUID(),
        row.email,
      );
    }
    const user = backup
      ? store.row(`SELECT u.sub,u.email FROM users u JOIN backup_emails b ON b.sub=u.sub
          WHERE u.sub=? AND u.email=? AND b.email=?`, backup.sub, row.email, backup.email)
      : linked
        ? store.row("SELECT sub,email FROM users WHERE sub=?", linked.sub)
        : store.row("SELECT sub,email FROM users WHERE email=?", row.email);
    if (!user) return null;
    const returnTo = setupRequired(store, user.sub) ? setupPath : row.return_to;
    recordSession(store, session, user.sub, time, returnTo);
    const challenge = enrolled ? reserveEnrollment(store, session, time) : null;
    return { ...user, returnTo, challenge };
  });
  if (!verified)
    return verifyForm(
      reg,
      form.challenge,
      "This code is incorrect, expired, or already used.",
      401,
      store.row("SELECT return_to FROM challenges WHERE key=?", key)
        ?.return_to || "/",
      enrolled,
    );
  if (verified.challenge) {
    // Email verification already succeeded. An unavailable passkey provider must
    // leave the seven-day session and authorization request usable.
    let enrollment;
    try {
      enrollment = await enrollmentPage(store, env, verified);
    } catch {
      /* Resume sign-in with the verified email session. */
    }
    if (enrollment) {
      enrollment.headers.set("Set-Cookie", sessionHeaders(token)["Set-Cookie"]);
      return enrollment;
    }
  }
  return signedIn(verified.returnTo, token);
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
    `<p>Signed in as ${escape(session.email)}</p>${otherAddresses}<p>Account ID <code>${escape(session.sub)}</code></p><p><a href="/profile">Profile</a></p><h2>Connections</h2>${rows || "<p>No active connections.</p>"}
    <form method="post" action="/logout"><button>Sign out</button></form>`,
  );
}
