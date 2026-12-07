import { validMailbox } from "./email-merge.js";
import { digest, emailCode, escape, hidden, now, page, redirect, reject, secret } from "./http.js";
import { sendCode } from "./mail.js";
import { limited } from "./storage.js";

export const profileActions = ["/profile/backup/start", "/profile/backup/verify", "/profile/backup/remove"];
const recentSignIn = (session) => session.issued > now() - 900;

export function profile(store, session, { message = "", status = 200, enrollment } = {}) {
  const backup = store.row("SELECT email FROM backup_emails WHERE sub=?", session.sub);
  const notice = message ? `<p role="alert">${escape(message)}</p>` : "";
  const current = backup
    ? `<p>Verified backup email<br><strong>${escape(backup.email)}</strong></p>`
    : "<p>No backup email set.</p>";
  const remove = backup ? `<form method="post" action="/profile/backup/remove">
    <button class="secondary">Remove backup email</button></form>` : "";
  let actions;
  if (enrollment) {
    actions = `<p>Enter the code sent to <strong>${escape(enrollment.email)}</strong>.</p>
    <form method="post" action="/profile/backup/verify">${hidden("challenge", enrollment.challenge)}
    <label>Verification code<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
    <button>Verify backup email</button></form><p><a href="/profile">Back to backup email settings</a></p>`;
  } else if (!recentSignIn(session)) {
    actions = '<p><a href="/profile?sign_in=1">Sign in again to change your backup email</a></p>';
  } else {
    actions = `<form method="post" action="/profile/backup/start">
    <label>${backup ? "New backup email" : "Backup email"}<input name="email" type="email" autocomplete="email" maxlength="254" required></label>
    <button>Send verification code</button></form>${remove}`;
  }
  return page("Profile", `<p>Use an inbox you can access if you lose access to your primary email.</p>
    ${current}${notice}${actions}<p><a href="/">Back to your account</a></p>`, status);
}

function isSignInAddress(store, sub, email) {
  return store.row(`SELECT 1 FROM users WHERE sub=? AND email=?
    UNION ALL SELECT 1 FROM login_aliases WHERE sub=? AND email=?`, sub, email, sub, email);
}

function clearBackupSignIns(store, sub) {
  store.sql.exec("DELETE FROM challenges WHERE key IN (SELECT key FROM backup_signins WHERE sub=?)", sub);
}

export async function updateBackup(store, env, session, path, form) {
  if (!session) reject("login_required", 401);
  if (path === "/profile/backup/verify") {
    if (!/^[\w-]{43}$/.test(form.challenge ?? "") || !/^\d{6}$/.test(form.code ?? ""))
      reject("invalid_request");
    const [key, proof] = await Promise.all([digest(form.challenge), digest(form.challenge + ":" + form.code)]);
    const result = store.transaction(() => {
      const row = store.row(`UPDATE backup_email_checks SET attempts=attempts+1
        WHERE key=? AND sub=? AND session=? AND expires>? AND attempts<5 RETURNING *`,
        key, session.sub, session.key, now());
      if (!row) return null;
      if (row.proof !== proof) return row.attempts < 5 ? row : null;
      if (isSignInAddress(store, session.sub, row.email)) return null;
      store.sql.exec(`INSERT INTO backup_emails(sub,email) VALUES (?,?)
        ON CONFLICT(sub) DO UPDATE SET email=excluded.email`, session.sub, row.email);
      store.sql.exec("DELETE FROM backup_email_checks WHERE key=?", key);
      clearBackupSignIns(store, session.sub);
      return true;
    });
    if (result === true) return redirect(session.resume === "/setup/account" ? session.resume : "/profile");
    return profile(store, session, {
      status: 401, message: "This code is incorrect, expired, or already used.",
      enrollment: result ? { email: result.email, challenge: form.challenge } : undefined,
    });
  }
  if (!recentSignIn(session)) return profile(store, session, { status: 403 });
  if (path === "/profile/backup/remove") {
    store.transaction(() => {
      store.sql.exec("DELETE FROM backup_emails WHERE sub=?", session.sub);
      store.sql.exec("DELETE FROM backup_email_checks WHERE sub=?", session.sub);
      clearBackupSignIns(store, session.sub);
    });
    return redirect("/profile");
  }

  const email = (form.email || "").trim().toLowerCase();
  if (!validMailbox(email) || isSignInAddress(store, session.sub, email))
    return profile(store, session, { status: 400, message: "Enter a valid email address different from your sign-in addresses." });
  if (!env.SIGN_IN_MAIL) reject("temporarily_unavailable", 503);
  const challenge = secret(), code = emailCode();
  const [key, proof, destinationKey] = await Promise.all([
    digest(challenge), digest(challenge + ":" + code), digest("backup-setup:" + email),
  ]);
  const time = now();
  if (limited(store, "backup-setup:" + session.sub, 1, 60, time) ||
      limited(store, destinationKey, 3, 600, time))
    return profile(store, session, { status: 429, message: "Please wait before requesting another code." });
  store.sql.exec(`INSERT OR REPLACE INTO backup_email_checks(key,sub,session,email,proof,expires)
    VALUES (?,?,?,?,?,?)`, key, session.sub, session.key, email, proof, time + 600);
  if (!(await sendCode(env, email, code, key))) {
    store.sql.exec("DELETE FROM backup_email_checks WHERE key=?", key);
    return profile(store, session, { status: 503, message: "Email delivery is unavailable. Try again in a minute." });
  }
  return profile(store, session, { enrollment: { email, challenge } });
}
