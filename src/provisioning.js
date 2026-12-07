import { validMailbox } from "./email-merge.js";
import { digest, escape, hidden, json, now, page, redirect, reject, secret, sessionKey } from "./http.js";
import { enrollmentPage, reserveEnrollment } from "./passkeys.js";
import { recordSession, signedIn } from "./sessions.js";

export const setupPath = "/setup/account";
const inviteLifetime = 48 * 3600;

export async function manageInvitation(store, request, env) {
  const params = new URL(request.url).searchParams;
  const email = params.get("email")?.trim().toLowerCase();
  const workspace = params.get("workspace");
  if (!validMailbox(email) || !/^[a-zA-Z0-9_-]{1,128}$/.test(workspace ?? "")) reject("invalid_request");
  const managed = () => store.row("SELECT * FROM provisioned_accounts WHERE email=? AND workspace_id=?", email, workspace);
  if (request.method === "GET") {
    const account = managed();
    const state = account
      ? !account.enabled ? "revoked" : account.sub ? account.completed ? "active" : "setup_required" : account.expires > now() ? "invited" : "expired"
      : existingAccount(store, email) ? "existing" : "none";
    return json({ state, subject: account?.sub ?? null });
  }
  if (request.method === "DELETE") {
    const cancelled = store.row(`UPDATE provisioned_accounts SET enabled=0,invite_key=NULL,expires=NULL
      WHERE email=? AND workspace_id=? AND sub IS NULL RETURNING email`, email, workspace);
    if (!cancelled) reject("invitation_not_cancellable", 409);
    return json({ state: "revoked" });
  }
  if (request.method !== "POST") reject("invalid_request", 405);
  // A workspace invitation is an authority to allocate a managed address, not
  // to grant verified identity for mailboxes outside this organization's domain.
  if (env.PROVISIONING_EMAIL_DOMAIN && email.split("@").at(-1) !== env.PROVISIONING_EMAIL_DOMAIN)
    reject("email_outside_managed_domain", 403);
  const code = secret();
  const key = await digest(code);
  const expires = now() + inviteLifetime;
  const created = store.transaction(() => {
    if (existingAccount(store, email)) return false;
    return !!store.row(`INSERT INTO provisioned_accounts(email,workspace_id,enabled,invite_key,expires) VALUES (?,?,1,?,?)
      ON CONFLICT(email) DO UPDATE SET enabled=1,invite_key=excluded.invite_key,expires=excluded.expires
      WHERE provisioned_accounts.workspace_id=excluded.workspace_id AND provisioned_accounts.sub IS NULL
      RETURNING email`, email, workspace, key, expires);
  });
  if (!created) reject("account_exists", 409);
  const link = new URL("/setup", env.ISSUER);
  link.searchParams.set("invite", code);
  return json({ state: "invited", link: link.href, expires }, 201);
}

function existingAccount(store, email) {
  return store.row("SELECT sub FROM users WHERE email=? UNION ALL SELECT sub FROM login_aliases WHERE email=?", email, email);
}

export async function acceptInvitation(store, code, submit = false, request) {
  const invalid = () => page("Setup link unavailable", "<p>Ask your administrator for a new setup link.</p>", 410);
  if (!/^[\w-]{43}$/.test(code ?? "")) return invalid();
  const key = await digest(code);
  const invite = store.row(
    "SELECT email FROM provisioned_accounts WHERE invite_key=? AND enabled=1 AND expires>? AND sub IS NULL", key, now(),
  );
  if (!invite) return invalid();
  if (!submit) {
    return page("Set up your Custos account", `<p>${escape(invite.email)}</p>
      <form action="/setup" method="post">${hidden("invite", code)}<button>Set up account</button></form>`);
  }
  const previous = await sessionKey(request);
  const token = secret();
  const session = await digest(token);
  const time = now();
  const accepted = store.transaction(() => {
    if (existingAccount(store, invite.email)) return false;
    const sub = crypto.randomUUID();
    if (!store.row(`UPDATE provisioned_accounts SET sub=?,invite_key=NULL,expires=NULL
      WHERE invite_key=? AND enabled=1 AND expires>? AND sub IS NULL RETURNING sub`, sub, key, time)) return false;
    store.sql.exec("INSERT INTO users(sub,email) VALUES (?,?)", sub, invite.email);
    store.sql.exec("DELETE FROM challenges WHERE email=?", invite.email);
    store.sql.exec("DELETE FROM sessions WHERE key=?", previous);
    recordSession(store, session, sub, time, setupPath);
    return true;
  });
  return accepted ? signedIn(setupPath, token) : invalid();
}

export function setupRequired(store, sub) {
  return !!store.row(`SELECT 1 FROM provisioned_accounts a WHERE a.sub=? AND a.completed=0`, sub);
}

export function emailReserved(store, email) {
  return !!store.row("SELECT 1 FROM provisioned_accounts WHERE email=? AND sub IS NULL", email);
}

export async function setupAccount(store, env, session) {
  if (!session) return null;
  if (!store.row("SELECT 1 FROM backup_emails WHERE sub=?", session.sub)) return redirect("/profile");
  if (store.row("SELECT 1 FROM passkeys WHERE sub=?", session.sub)) {
    store.sql.exec("UPDATE provisioned_accounts SET completed=1 WHERE sub=?", session.sub);
    return page("Account ready", '<p>Your backup email and passkey are set.</p><p><a href="/">Go to your account</a></p>');
  }
  const challenge = store.transaction(() => {
    store.sql.exec("DELETE FROM passkey_enrollments WHERE session=?", session.key);
    return reserveEnrollment(store, session.key, now());
  });
  return enrollmentPage(store, env, { ...session, challenge, returnTo: setupPath, continueLabel: "Reload this step" });
}
