import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { emailMergeConfig, mergeVerifiedEmail } from "../src/email-merge.js";
import { initialize } from "../src/storage.js";

test("the explicitly selected unused duplicate can become the surviving account’s primary", () => {
  const db = new DatabaseSync(":memory:");
  const sql = { exec(query, ...params) {
    if (params.length) return { toArray: () => db.prepare(query).all(...params) };
    if (query.startsWith("SELECT")) return { toArray: () => db.prepare(query).all() };
    db.exec(query);
    return { toArray: () => [] };
  } };
  // Durable Object SQL executes eagerly.
  const store = { sql: { exec(query, ...params) {
    const result = sql.exec(query, ...params).toArray();
    return { toArray: () => result };
  } }, row(query, ...params) {
    return sql.exec(query, ...params).toArray()[0];
  } };
  initialize(store.sql);
  const current = "existing@example.test", primary = "duplicate@example.test";
  const subject = "10000000-0000-4000-8000-000000000001";
  const configuration = {subject,current,primary,alias:primary};
  assert.deepEqual(emailMergeConfig(JSON.stringify(configuration)), configuration);
  db.prepare("INSERT INTO users (sub,email) VALUES (?,?),(?,?)").run(subject,current,"duplicate",primary);
  db.exec("INSERT INTO approvals VALUES ('duplicate','site','resource','email')");
  assert.throws(() => mergeVerifiedEmail(store, JSON.stringify(configuration), primary), /email_merge_conflict/);
  db.exec("INSERT INTO approvals VALUES ('10000000-0000-4000-8000-000000000001','site','resource','email')");
  const revoke = {...configuration,revokeDuplicateConnections:true};
  mergeVerifiedEmail(store, JSON.stringify(revoke), primary);
  assert.deepEqual(db.prepare("SELECT sub FROM approvals").all().map(row => row.sub), [subject]);
  mergeVerifiedEmail(store, JSON.stringify(configuration), primary);
  assert.deepEqual([...db.prepare("SELECT sub,email FROM users").all().map(row => [row.sub,row.email])], [[subject,primary]]);
  assert.deepEqual([...db.prepare("SELECT sub,email FROM login_aliases").all().map(row => [row.sub,row.email])], [[subject,current]]);
  db.close();
});
