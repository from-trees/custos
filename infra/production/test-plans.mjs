// Exercise the locked provider against a loopback Cloudflare API, including state import.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const exec = promisify(execFile);
const account = "1".repeat(32),
  zone = "2".repeat(32),
  id = "3".repeat(32);
const hostname = "signin.from-trees.com";
let service;
const server = createServer((req, res) => {
  const path = new URL(req.url, "http://localhost").pathname;
  const domain = {
    id,
    hostname,
    service,
    zone_id: zone,
    zone_name: "from-trees.com",
    environment: "production",
  };
  const zoneData = {
    id: zone,
    name: "from-trees.com",
    status: "active",
    account: { id: account, name: "Fixture" },
  };
  let result;
  if (req.method === "GET" && path === "/zones") result = [zoneData];
  if (req.method === "GET" && path === "/zones/" + zone) result = zoneData;
  if (req.method === "GET" && path === `/accounts/${account}/workers/domains`)
    result = service ? [domain] : [];
  if (
    req.method === "GET" &&
    path === `/accounts/${account}/workers/domains/${id}`
  )
    result = domain;
  res.writeHead(result ? 200 : 404, { "Content-Type": "application/json" });
  res.end(
    JSON.stringify({
      success: !!result,
      errors: [],
      messages: [],
      result,
      result_info: {
        page: 1,
        per_page: 50,
        total_pages: 1,
        count: Array.isArray(result) ? result.length : 1,
      },
    }),
  );
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const dir = await mkdtemp(join(tmpdir(), "custos-domain-plan-"));
try {
  await copyFile(new URL("./main.tf", import.meta.url), join(dir, "main.tf"));
  await copyFile(
    new URL("./.terraform.lock.hcl", import.meta.url),
    join(dir, ".terraform.lock.hcl"),
  );
  await writeFile(
    join(dir, "test_override.tf"),
    `provider "cloudflare" {
    base_url = "http://127.0.0.1:${server.address().port}/"
    api_token = "${"a".repeat(40)}"
  }`,
  );
  const tf = (...args) =>
    exec("terraform", args, {
      cwd: dir,
      env: {
        PATH: process.env.PATH,
        TF_DATA_DIR: join(import.meta.dirname, ".terraform"),
        TF_IN_AUTOMATION: "true",
      },
    });
  const plan = async () => {
    await tf("plan", "-input=false", "-no-color", "-out=domain.tfplan");
    const { stdout } = await tf("show", "-json", "domain.tfplan");
    const plan = JSON.parse(stdout);
    assert.equal(plan.planned_values.outputs.account_id.value, account);
    return plan.resource_changes.find(
      (c) => c.address === "cloudflare_workers_custom_domain.custos",
    ).change;
  };
  let change = await plan();
  assert.deepEqual(change.actions, ["create"]);
  assert.equal(change.after.hostname, hostname);
  assert.equal(change.after.service, "custos");
  service = "custos";
  change = await plan();
  assert.equal(change.importing.id, `${account}/${id}`);
  assert.deepEqual(change.actions, ["no-op"]);
  service = "another-worker";
  await assert.rejects(plan, /already attached to a different Worker/);
  console.log(
    "Verified first release, repeat import, and conflicting ownership.",
  );
} finally {
  server.close();
  await rm(dir, { recursive: true, force: true });
}
