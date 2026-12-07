import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { authorize } from "./authorize.js";
import {
  DAY,
  Problem,
  json,
  now,
  readForm,
  redirect,
  reject,
  secured,
  sessionKey,
  setCookie,
} from "./http.js";
import { account, currentSession, loginForm, start, verify } from "./login.js";
import { handlePasskey, passkeyRoutes } from "./passkeys.js";
import { passkeyScript } from "./passkeys-browser.js";
import { metadata, signing } from "./oidc.js";
import { profile, profileActions, updateBackup } from "./profile.js";
import { acceptInvitation, manageInvitation, setupAccount, setupPath } from "./provisioning.js";
import { registry } from "./registry.js";
import { cleanup, initialize } from "./storage.js";
import { exchange, introspect, revoke, userinfo } from "./tokens.js";

const discovery = [
  "/.well-known/openid-configuration",
  "/.well-known/oauth-authorization-server",
];
const publicApi = new Set([
  ...discovery,
  "/jwks",
  "/token",
  "/revoke",
  "/userinfo",
]);
const browserActions = new Set([
  ...passkeyRoutes,
  ...profileActions,
  "/login/start",
  "/login/verify",
  "/logout",
  "/connections/revoke",
  "/setup",
  "/authorize",
]);

export class Identity extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.transaction(() => initialize(this.sql));
  }
  row(query, ...params) {
    return this.sql.exec(query, ...params).toArray()[0];
  }
  transaction(fn) {
    return this.ctx.storage.transactionSync(fn);
  }
  async scheduleCleanup() {
    if ((await this.ctx.storage.getAlarm()) === null)
      await this.ctx.storage.setAlarm(Date.now() + DAY * 1000);
  }
  async alarm() {
    cleanup(this.sql, now());
    if (
      ["limits", "challenges", "sessions", "grants", "passkey_logins", "passkey_enrollments", "backup_email_checks"].some((table) =>
        this.row(`SELECT 1 FROM ${table} LIMIT 1`),
      )
    )
      await this.ctx.storage.setAlarm(Date.now() + DAY * 1000);
  }
  async fetch(request) {
    try {
      return await this.route(request);
    } catch (error) {
      if (error instanceof Problem) {
        const headers =
          error.message === "invalid_client"
            ? { "WWW-Authenticate": 'Basic realm="Custos"' }
            : {};
        return json({ error: error.message }, error.status, headers);
      }
      return json({ error: "server_error" }, 500);
    }
  }
  async route(request) {
    const u = new URL(request.url),
      p = u.pathname,
      env = this.env,
      reg = registry(env);
    if (u.origin === "https://custos.internal" && p === "/invitations")
      return manageInvitation(this, request, env);
    if (request.method === "GET") {
      if (p === "/setup") return acceptInvitation(this, u.searchParams.get("invite"));
      if (p === setupPath)
        return (await setupAccount(this, env, await currentSession(this, request))) ?? loginForm(setupPath);
      if (p === "/ready") {
        try {
          const response = await env.SIGN_IN_MAIL.fetch(
            "https://mail.internal/ready",
            { signal: AbortSignal.timeout(5000) },
          );
          if (response.status === 204)
            return new Response(null, { status: 204 });
        } catch {
          /* the credential service is unavailable */
        }
        return new Response(null, { status: 503 });
      }
      if (discovery.includes(p)) return metadata(env, reg);
      if (p === "/jwks") return json({ keys: [signing(env).publicKey] });
      if (p === "/userinfo") return userinfo(this, request, env, reg);
      if (p === "/")
        return account(this, await currentSession(this, request), reg);
      if (p === "/profile") {
        const session = await currentSession(this, request);
        return session && u.searchParams.get("sign_in") !== "1"
          ? profile(this, session)
          : loginForm("/profile", "", 200, session?.email);
      }
      if (p === "/authorize")
        return authorize(this, request, env, reg, u.search.slice(1));
    }
    if (request.method === "POST") {
      if (browserActions.has(p) && request.headers.get("Origin") !== env.ISSUER)
        reject("invalid_request", 403);
      if (p === "/userinfo") return userinfo(this, request, env, reg);
      if (passkeyRoutes.has(p)) return handlePasskey(this, env, request, p);
      const form = await readForm(request);
      if (p === "/setup") {
        await this.scheduleCleanup();
        return acceptInvitation(this, form.invite, true, request);
      }
      if (p === "/login/start") {
        await this.scheduleCleanup();
        return start(this, env, request, form, reg);
      }
      if (p === "/login/verify") return verify(this, env, form, reg);
      if (profileActions.includes(p)) {
        const session = await currentSession(this, request);
        if (session && p === "/profile/backup/start") await this.scheduleCleanup();
        return updateBackup(this, env, session, p, form);
      }
      if (p === "/authorize")
        return authorize(this, request, env, reg, form.request, form);
      if (p === "/token") return exchange(this, request, env, reg, form);
      if (p === "/introspect") return introspect(this, request, env, reg, form);
      if (p === "/revoke") return revoke(this, request, reg, form);
      if (p === "/connections/revoke") {
        const session = await currentSession(this, request);
        if (!session) reject("login_required", 401);
        // Accept forms from account pages opened before the consent-store upgrade.
        const target = form.grant
          ? this.row(
              "SELECT client,resource FROM grants WHERE sub=? AND id=?",
              session.sub,
              form.grant,
            )
          : form;
        if (target?.client && target.resource) {
          this.transaction(() => {
            const args = [session.sub, target.client, target.resource];
            this.sql.exec(
              "DELETE FROM approvals WHERE sub=? AND client=? AND resource=?",
              ...args,
            );
            this.sql.exec(
              "DELETE FROM grants WHERE sub=? AND client=? AND resource=?",
              ...args,
            );
          });
        }
        return redirect("/");
      }
      if (p === "/logout") {
        this.sql.exec(
          "DELETE FROM sessions WHERE key=?",
          await sessionKey(request),
        );
        return redirect("/", { "Set-Cookie": setCookie("", 0) });
      }
    }
    return json({ error: "not_found" }, 404);
  }
}

export class Provisioning extends WorkerEntrypoint {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.origin !== "https://custos.internal" || url.pathname !== "/invitations")
      return json({ error: "not_found" }, 404);
    const response = await this.env.IDENTITY.getByName("provider").fetch(request);
    return secured(response);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol !== "https:" || url.origin !== env.ISSUER)
      return secured(json({ error: "unknown_issuer" }, 404));
    if (url.search.length > 8192)
      return secured(json({ error: "invalid_request" }, 414));
    if (request.method === "GET" && url.pathname === "/passkeys.js") {
      const script = secured(new Response(passkeyScript, {
        headers: { "Content-Type": "text/javascript; charset=utf-8" },
      }));
      script.headers.set("Cross-Origin-Resource-Policy", "same-origin");
      return script;
    }
    // Handle protocol errors inside the object before crossing the binding boundary.
    const response =
      request.method === "OPTIONS" && publicApi.has(url.pathname)
        ? new Response(null, { status: 204 })
        : await env.IDENTITY.getByName("provider").fetch(request);
    const result = secured(response);
    if (discovery.includes(url.pathname) && env.RELEASE?.tag)
      result.headers.set("X-Custos-Revision", env.RELEASE.tag);
    if (publicApi.has(url.pathname)) {
      result.headers.set("Access-Control-Allow-Origin", "*");
      result.headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      result.headers.set(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type",
      );
    }
    const redirectOrigin = result.headers.get("X-Consent-Redirect-Origin");
    if (redirectOrigin) {
      result.headers.set(
        "Content-Security-Policy",
        result.headers
          .get("Content-Security-Policy")
          .replace(
            "form-action 'self'",
            "form-action 'self' " + redirectOrigin,
          ),
      );
      result.headers.delete("X-Consent-Redirect-Origin");
    }
    return result;
  },
};
