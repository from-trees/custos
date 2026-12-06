import { reject } from "./http.js";

const mailbox = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

export function validMailbox(email) {
  return typeof email === "string" && email.length <= 254 &&
    email.indexOf("@") <= 64 && mailbox.test(email);
}

export function emailMergeConfig(raw) {
  const { subject, current, primary, alias, revokeDuplicateConnections } = JSON.parse(raw);
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(subject ?? "") ||
      ![current, primary, alias].every(validMailbox) ||
      current === primary || current === alias ||
      (revokeDuplicateConnections !== undefined && typeof revokeDuplicateConnections !== "boolean")) throw Error("Invalid Custos email merge settings");
  return { subject, current, primary, alias, ...(revokeDuplicateConnections === true ? { revokeDuplicateConnections } : {}) };
}

// Called inside the code verification transaction, after proof of the new inbox.
export function mergeVerifiedEmail(store, settings, email) {
  if (!settings) return;
  const { subject, current, primary, alias, revokeDuplicateConnections } = emailMergeConfig(settings);
  if (email !== primary) return;

  const survivor = store.row("SELECT email FROM users WHERE sub=?", subject);
  const primaryAlias = store.row("SELECT sub FROM login_aliases WHERE email=?", primary);
  const aliasCount = alias === primary ? 1 : 2;
  const formerAliases = store.sql.exec("SELECT email,sub FROM login_aliases WHERE email IN (?,?)", current, alias).toArray();
  if (survivor?.email === primary && !primaryAlias &&
      formerAliases.length === aliasCount && formerAliases.every(row => row.sub === subject)) return;

  const occupied = store.row("SELECT sub FROM users WHERE email=?", primary);
  if (survivor?.email !== current) reject("email_merge_subject_mismatch", 409);
  if ((occupied && alias !== primary) || primaryAlias || formerAliases.length)
    reject("email_merge_conflict", 409);

  const retired = store.row("SELECT sub FROM users WHERE email=?", alias);
  if (retired) {
    if (store.row("SELECT 1 FROM login_aliases WHERE sub=? LIMIT 1", retired.sub))
      reject("email_merge_duplicate_has_aliases", 409);
    if (!revokeDuplicateConnections && ["approvals", "grants"].some(table =>
      store.row(`SELECT 1 FROM ${table} WHERE sub=? LIMIT 1`, retired.sub)))
      reject("email_merge_conflict", 409);
    store.sql.exec("DELETE FROM approvals WHERE sub=?", retired.sub);
    store.sql.exec("DELETE FROM grants WHERE sub=?", retired.sub);
    store.sql.exec("DELETE FROM consents WHERE session IN (SELECT key FROM sessions WHERE sub=?)", retired.sub);
    store.sql.exec("DELETE FROM sessions WHERE sub=?", retired.sub);
    store.sql.exec("DELETE FROM users WHERE sub=?", retired.sub);
  }
  store.sql.exec("DELETE FROM challenges WHERE email IN (?,?,?)", current, alias, primary);
  store.sql.exec("UPDATE users SET email=? WHERE sub=?", primary, subject);
  store.sql.exec("INSERT INTO login_aliases(email,sub) VALUES (?,?)", current, subject);
  if (alias !== primary) store.sql.exec("INSERT INTO login_aliases(email,sub) VALUES (?,?)", alias, subject);
}
