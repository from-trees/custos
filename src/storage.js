export function initialize(sql) {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS users (sub TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS provisioned_accounts (
      email TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, sub TEXT UNIQUE, enabled INTEGER NOT NULL,
      invite_key TEXT UNIQUE, expires INTEGER, completed INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS login_aliases (email TEXT PRIMARY KEY, sub TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS challenges (key TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, proof TEXT NOT NULL,
      return_to TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS backup_emails (
      sub TEXT PRIMARY KEY REFERENCES users(sub) ON DELETE CASCADE, email TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS backup_email_checks (
      key TEXT PRIMARY KEY, sub TEXT NOT NULL UNIQUE REFERENCES users(sub) ON DELETE CASCADE,
      session TEXT NOT NULL, email TEXT NOT NULL, proof TEXT NOT NULL, expires INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0);
    -- Keep the backup marker until its challenge is consumed, even if the account is removed.
    CREATE TABLE IF NOT EXISTS backup_signins (
      key TEXT PRIMARY KEY REFERENCES challenges(key) ON DELETE CASCADE,
      sub TEXT NOT NULL, email TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS backup_signins_subject ON backup_signins(sub);
    CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (key TEXT PRIMARY KEY, sub TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL, resume TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, sub TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE,
      public_key BLOB NOT NULL, counter INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS user_passkeys ON passkeys(sub);
    CREATE TABLE IF NOT EXISTS passkey_enrollments (session TEXT PRIMARY KEY, challenge TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS passkey_logins (key TEXT PRIMARY KEY, challenge TEXT NOT NULL,
      return_to TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS consents (key TEXT PRIMARY KEY, session TEXT NOT NULL, request TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, sub TEXT NOT NULL, client TEXT NOT NULL, resource TEXT NOT NULL,
      scope TEXT NOT NULL, redirect TEXT NOT NULL, challenge TEXT NOT NULL, nonce TEXT NOT NULL, auth_time INTEGER NOT NULL,
      code_key TEXT UNIQUE, code_expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS user_grants ON grants(sub);
    CREATE TABLE IF NOT EXISTS tokens (key TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
      kind TEXT NOT NULL, expires INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS grant_tokens ON tokens(grant_id);
  `);
  // Seed once, while upgrading a store whose outstanding grants already represent explicit consent.
  if (
    !sql
      .exec(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='approvals'",
      )
      .toArray().length
  ) {
    sql.exec(`CREATE TABLE approvals (sub TEXT NOT NULL, client TEXT NOT NULL, resource TEXT NOT NULL,
      scope TEXT NOT NULL, PRIMARY KEY(sub, client, resource, scope))`);
    sql.exec(`INSERT OR IGNORE INTO approvals
      SELECT g.sub,g.client,g.resource,s.value FROM grants g,
      json_each(replace(json_array(g.scope),' ','","')) s
      WHERE g.expires>unixepoch() AND (g.used=1 OR g.code_expires>unixepoch())`);
  }
}
export function cleanup(sql, time) {
  for (const table of [
    "limits",
    "challenges",
    "backup_email_checks",
    "sessions",
    "consents",
    "passkey_enrollments",
    "passkey_logins",
    "tokens",
    "grants",
  ]) {
    sql.exec(`DELETE FROM ${table} WHERE expires <= ?`, time);
  }
  sql.exec("DELETE FROM grants WHERE used=0 AND code_expires <= ?", time);
}

export function limited(store, key, max, duration, time) {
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
