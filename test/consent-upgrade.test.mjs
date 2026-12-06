import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

test("an existing store remembers live approvals exactly once", async () => {
  const dir = await mkdtemp(join(tmpdir(), "custos-approval-upgrade-"));
  const storage = await readFile("src/storage.js", "utf8");
  const base = await readFile("dist/index.js", "utf8");
  const options = (fixture) =>
    convertV4MiniflareOptions({
      modules: [
        { type: "ESModule", path: "fixture.mjs", contents: fixture },
        { type: "ESModule", path: "provider.mjs", contents: base },
        { type: "ESModule", path: "storage.mjs", contents: storage },
      ],
      compatibilityDate: "2026-05-01",
      durableObjects: { IDENTITY: { className: "Identity", useSQLite: true } },
      resourcePersistencePath: dir,
    });
  const old = `
    import {DurableObject} from "cloudflare:workers";
    import {initialize} from "./storage.mjs";
    export class Identity extends DurableObject {
      seed(){
        const sql=this.ctx.storage.sql;
        initialize(sql);
        sql.exec("DROP TABLE approvals");
        for (const [id,used,code,expiry] of [["active",1,-10,3600],["pending",0,60,3600],["unused",0,-1,3600],["expired",1,-10,-1]]) {
          sql.exec("INSERT INTO grants(id,sub,client,resource,scope,redirect,challenge,nonce,auth_time,code_expires,used,expires) VALUES(?, 'user', ?, 'resource','openid email','','','',0,unixepoch()+?,?,unixepoch()+?)",id,id,code,used,expiry);
        }
      }
    }
    export default {};
  `;
  const updated = `
    import {Identity as Provider} from "./provider.mjs";
    export class Identity extends Provider {
      scopes(){return this.sql.exec("SELECT client,scope FROM approvals ORDER BY client,scope").toArray();}
      forget(){this.sql.exec("DELETE FROM approvals");}
    }
    export default {};
  `;
  let mf;
  try {
    mf = new Miniflare(options(old));
    const object = async () =>
      (await mf.getDurableObjectNamespace("IDENTITY")).getByName("provider");
    await (await object()).seed();
    await mf.dispose();
    mf = new Miniflare(options(updated));
    const upgraded = await object();
    assert.deepEqual(
      await upgraded.scopes(),
      ["active", "pending"].flatMap((client) =>
        ["email", "openid"].map((scope) => ({ client, scope })),
      ),
    );
    await upgraded.forget();
    await mf.dispose();
    mf = new Miniflare(options(updated));
    assert.deepEqual(await (await object()).scopes(), []);
  } finally {
    await mf?.dispose();
    await rm(dir, { recursive: true, force: true });
  }
});
