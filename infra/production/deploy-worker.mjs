import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { emailMergeConfig } from "../../src/email-merge.js";
import { registry } from "../../src/registry.js";

export async function secretNames(account, token, request = fetch) {
  const response = await request(
    `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/custos/secrets`,
    {
      headers: { Authorization: "Bearer " + token },
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    },
  );
  const body = await response.json();
  if (
    response.status === 404 &&
    body.errors?.some((e) => [10007, 10090].includes(e.code))
  )
    return new Set();
  if (!response.ok || !body.success || !Array.isArray(body.result))
    throw Error(
      `Could not list Custos secret names (HTTP ${response.status}).`,
    );
  return new Set(body.result.map((binding) => binding.name));
}

export function releaseSecrets(existing, settings) {
  const secrets = {};
  if (settings.CUSTOS_REGISTRY) {
    registry({ REGISTRY: settings.CUSTOS_REGISTRY });
    secrets.REGISTRY = settings.CUSTOS_REGISTRY;
  } else if (!existing.has("REGISTRY")) {
    secrets.REGISTRY = JSON.stringify({ clients: [], resources: [] });
  }
  if (settings.CUSTOS_METIS_REGISTRATION) {
    registry({ REGISTRY: settings.CUSTOS_REGISTRY || '{"clients":[],"resources":[]}',
      METIS_REGISTRATION: settings.CUSTOS_METIS_REGISTRATION });
    secrets.METIS_REGISTRATION = settings.CUSTOS_METIS_REGISTRATION;
  }
  if (!existing.has("SIGNING_JWK")) {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
    secrets.SIGNING_JWK = JSON.stringify({
      ...privateKey.export({ format: "jwk" }),
      kid: randomUUID(),
      alg: "RS256",
      use: "sig",
    });
  }
  for (const name of ["FTOPS_CLIENT_SECRET_HASH", "CABINITRON_CLIENT_SECRET_HASH"]) {
    if (settings["CUSTOS_" + name]) secrets[name] = settings["CUSTOS_" + name];
  }
  if (secrets.FTOPS_CLIENT_SECRET_HASH || secrets.CABINITRON_CLIENT_SECRET_HASH) {
    registry({
      REGISTRY: settings.CUSTOS_REGISTRY || '{"clients":[],"resources":[]}',
      METIS_REGISTRATION: settings.CUSTOS_METIS_REGISTRATION,
      FTOPS_CLIENT_SECRET_HASH: secrets.FTOPS_CLIENT_SECRET_HASH,
      CABINITRON_CLIENT_SECRET_HASH: secrets.CABINITRON_CLIENT_SECRET_HASH,
    });
  }
  if (settings.CUSTOS_EMAIL_MERGE) {
    secrets.EMAIL_MERGE = JSON.stringify(emailMergeConfig(settings.CUSTOS_EMAIL_MERGE));
  }
  return secrets;
}

if (import.meta.main) {
  const {
    CLOUDFLARE_ACCOUNT_ID: account,
    CLOUDFLARE_API_TOKEN: token,
    GITHUB_SHA: sha,
  } = process.env;
  if (
    !/^[a-f0-9]{32}$/.test(account || "") ||
    !token ||
    !/^[a-f0-9]{40}$/.test(sha || "")
  )
    throw Error(
      "Expected the discovered Cloudflare account, API credential and release commit.",
    );
  const secrets = releaseSecrets(
    await secretNames(account, token),
    process.env,
  );
  const dir = await mkdtemp(join(tmpdir(), "custos-release-"));
  try {
    const args = ["deploy", "--tag", sha];
    if (Object.keys(secrets).length) {
      const file = join(dir, "worker-secrets.json");
      await writeFile(file, JSON.stringify(secrets), { mode: 0o600 });
      args.push("--secrets-file", file);
    }
    execFileSync("node_modules/.bin/wrangler", args, { stdio: "inherit" });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
