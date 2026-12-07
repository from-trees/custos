export const now = () => Math.floor(Date.now() / 1000);
export const DAY = 86400;
export const SESSION_SECONDS = 7 * DAY;
export const GRANT_SECONDS = 30 * DAY;
const encoder = new TextEncoder();
export function b64u(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}
export function secret() {
  return b64u(crypto.getRandomValues(new Uint8Array(32)));
}
export async function digest(value) {
  return b64u(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
export function emailCode() {
  const word = new Uint32Array(1);
  do {
    crypto.getRandomValues(word);
  } while (word[0] >= 4294000000);
  return String(word[0] % 1000000).padStart(6, "0");
}
export class Problem extends Error {
  constructor(code, status = 400) {
    super(code);
    this.status = status;
  }
}
export function reject(code, status) {
  throw new Problem(code, status);
}
export const json = (value, status = 200, headers = {}) =>
  Response.json(value, { status, headers });
export const redirect = (url, headers = {}) =>
  new Response(null, {
    status: 303,
    headers: { Location: String(url), ...headers },
  });
export function loginReturn(to, issuer) {
  let url;
  try {
    url = new URL(to, issuer);
  } catch {
    reject("invalid_request");
  }
  if (
    url.origin !== issuer || url.href !== issuer + to ||
    (to !== "/" && to !== "/profile" && to !== "/setup/account" && url.pathname !== "/authorize") || url.hash
  ) reject("invalid_request");
  return to;
}

export function secured(response) {
  const headers = new Headers(response.headers);
  const passkeyScript = headers.has("X-Custos-Passkey-Script");
  headers.delete("X-Custos-Passkey-Script");
  headers.set("Cache-Control", "no-store");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" +
      (passkeyScript ? "; script-src 'self'; connect-src 'self'" : ""),
  );
  headers.set("Referrer-Policy", "same-origin");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  return new Response(response.body, { status: response.status, headers });
}
export function unique(params) {
  const seen = new Set();
  for (const [name] of params) {
    if (seen.has(name)) reject("invalid_request");
    seen.add(name);
  }
  return Object.fromEntries(params);
}
export async function readForm(request) {
  if (
    request.headers.get("Content-Type")?.split(";")[0].trim() !==
    "application/x-www-form-urlencoded"
  )
    reject("invalid_request", 415);
  const reader = request.body?.getReader();
  if (!reader) reject("invalid_request");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0,
    body = "";
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    size += chunk.value.length;
    if (size > 16384) {
      await reader.cancel();
      reject("invalid_request", 413);
    }
    try {
      body += decoder.decode(chunk.value, { stream: true });
    } catch {
      reject("invalid_request");
    }
  }
  try {
    body += decoder.decode();
  } catch {
    reject("invalid_request");
  }
  return unique(new URLSearchParams(body));
}
export const escape = (value) =>
  String(value).replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[c],
  );
export const hidden = (name, value) =>
  `<input type="hidden" name="${escape(name)}" value="${escape(value)}">`;
export function page(title, body, status = 200) {
  return new Response(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)} · Custos</title><style>
:root{font:17px/1.55 system-ui,sans-serif;color:#17372e;background:#f5f5ef}main{max-width:31rem;margin:9vh auto;padding:1.5rem}
header{font-weight:650;letter-spacing:.04em}h1{font:2.3rem/1.1 Georgia,serif;margin:2rem 0 1rem}
input:not([type=hidden],[type=checkbox]),button{box-sizing:border-box;font:inherit;padding:.65rem .9rem;border:1px solid #527268;border-radius:.3rem}
input:not([type=hidden],[type=checkbox]){display:block;width:100%;margin:.35rem 0 1rem}button{background:#174c3d;color:white;cursor:pointer;margin:.3rem .5rem .3rem 0}
#passkey-enrollment a{display:block;margin-top:.5rem}.passkey-choice{padding:.75rem 0;margin:.5rem 0;border-top:1px solid #b6c3b9}.passkey-choice p{margin:.2rem 0 .55rem}
.secondary{background:transparent;color:#174c3d}li,p{overflow-wrap:anywhere}section{border-top:1px solid #b6c3b9;padding:1rem 0}
</style><main><header>From Trees · Custos</header><h1>${escape(title)}</h1>${body}</main></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}
export const COOKIE = "__Host-custos-session";
export const setCookie = (token, seconds) =>
  `${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${seconds}`;
export async function sessionKey(request) {
  const value = (request.headers.get("Cookie") || "")
    .split(";")
    .map((s) => s.trim())
    .find((s) => s.startsWith(COOKIE + "="))
    ?.slice(COOKIE.length + 1);
  return /^[A-Za-z0-9_-]{43}$/.test(value || "") ? digest(value) : "";
}
