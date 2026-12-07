import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { digest, escape, hidden, json, loginReturn, now, page, readForm, reject, secret } from "./http.js";
import { currentSession, recordSession, sessionHeaders } from "./sessions.js";
import { limited } from "./storage.js";

const attemptCookie = "__Host-custos-passkey";
const attemptSeconds = 120;
const enrollmentSeconds = 300;
const keyLimit = 20;

const rpId = (env) => new URL(env.ISSUER).hostname;
const userHandle = (sub) => new TextEncoder().encode(sub);

export const passkeyPage = (response) => {
  response.headers.set("X-Custos-Passkey-Script", "1");
  return response;
};

export function reserveEnrollment(store, session, time) {
  const challenge = secret();
  store.sql.exec(
    "INSERT INTO passkey_enrollments(session,challenge,expires) VALUES (?,?,?)",
    session, challenge, time + enrollmentSeconds,
  );
  return challenge;
}

export async function enrollmentPage(store, env, { sub, email, returnTo, challenge, continueLabel = "Continue without a passkey" }) {
  const credentials = store.sql.exec("SELECT id FROM passkeys WHERE sub=?", sub).toArray();
  if (credentials.length >= keyLimit) return null;
  const options = await generateRegistrationOptions({
    rpName: "From Trees · Custos",
    rpID: rpId(env),
    userID: userHandle(sub),
    userName: email,
    challenge: isoBase64URL.toBuffer(challenge),
    excludeCredentials: credentials,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    attestationType: "none",
    supportedAlgorithmIDs: [-7, -257],
    timeout: 60000,
  });
  return passkeyPage(page("Create a passkey", `
    <section id="passkey-enrollment" data-options="${escape(JSON.stringify(options))}">
    <p>Use your device unlock to create a passkey for Custos.</p>
    <p role="status" data-passkey-status></p>
    <button type="button" data-passkey-create>Create passkey</button>
    <a href="${escape(returnTo)}" data-passkey-continue>${escape(continueLabel)}</a>
    </section><script src="/passkeys.js" defer></script>`));
}

export function passkeyLogin(returnTo) {
  return `<section id="passkey-login" hidden>
    ${hidden("return_to", returnTo)}
    <p role="status" data-passkey-status>Looking for a passkey…</p>
    <button type="button" data-passkey-cancel>Cancel passkey sign-in</button>
    <button type="button" data-passkey-retry hidden>Use a passkey</button>
    </section><noscript><style>#email-login[hidden]{display:block}</style></noscript>
    <script src="/passkeys.js" defer></script>`;
}

async function startPasskey(store, env, request, form) {
  const returnTo = loginReturn(form.return_to ?? "/", env.ISSUER);
  const token = secret(), time = now();
  const bucket = await digest("passkey-ip:" + (request.headers.get("CF-Connecting-IP") || "unknown"));
  const key = await digest(token);
  const options = await generateAuthenticationOptions({
    rpID: rpId(env), userVerification: "required", timeout: 60000,
  });
  if (limited(store, bucket, 30, attemptSeconds, time)) reject("passkey_unavailable", 429);
  store.sql.exec(
    "INSERT INTO passkey_logins(key,challenge,return_to,expires) VALUES (?,?,?,?)",
    key, options.challenge, returnTo, time + attemptSeconds,
  );
  return json(options, 200, {
    "Set-Cookie": `${attemptCookie}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${attemptSeconds}`,
  });
}

function unpackCredential(form) {
  let value;
  try {
    value = JSON.parse(form.credential ?? "");
  } catch {
    reject("invalid_passkey");
  }
  if (!/^[A-Za-z0-9_-]{1,1366}$/.test(value?.id ?? "")) reject("invalid_passkey");
  return value;
}

async function authenticatePasskey(store, env, request, form) {
  const token = (request.headers.get("Cookie") ?? "")
    .split(";").map(piece => piece.trim()).find(piece => piece.startsWith(attemptCookie + "="))
    ?.slice(attemptCookie.length + 1);
  if (!/^[A-Za-z0-9_-]{43}$/.test(token ?? "")) reject("invalid_passkey", 401);
  const key = await digest(token);
  const attempt = store.row(
    "DELETE FROM passkey_logins WHERE key=? AND expires>? RETURNING *",
    key, now(),
  );
  if (!attempt) reject("invalid_passkey", 401);
  const response = unpackCredential(form);
  const credential = store.row(
    "SELECT p.* FROM passkeys p JOIN users u ON u.sub=p.sub WHERE p.id=?",
    response.id,
  );
  if (!credential || response.response?.userHandle !== isoBase64URL.fromBuffer(userHandle(credential.sub)))
    reject("invalid_passkey", 401);
  let verified;
  try {
    verified = await verifyAuthenticationResponse({
      response, expectedChallenge: attempt.challenge,
      expectedOrigin: env.ISSUER, expectedRPID: rpId(env), requireUserVerification: true,
      credential: {
        id: credential.id, publicKey: new Uint8Array(credential.public_key), counter: credential.counter,
      },
    });
  } catch {
    reject("invalid_passkey", 401);
  }
  if (!verified.verified) reject("invalid_passkey", 401);
  const session = secret();
  const sessionKey = await digest(session);
  store.transaction(() => {
    if (!store.row(
      "UPDATE passkeys SET counter=? WHERE id=? AND sub=? AND counter=? RETURNING id",
      verified.authenticationInfo.newCounter, credential.id, credential.sub, credential.counter,
    )) reject("invalid_passkey", 401);
    recordSession(store, sessionKey, credential.sub, now(), attempt.return_to);
  });
  // The browser follows this path as a navigation. Fetch must not follow an OAuth
  // redirect to another origin or the consent screen could be lost to a CORS error.
  return json({ returnTo: attempt.return_to }, 200, sessionHeaders(session));
}

async function registerPasskey(store, env, request, form) {
  const session = await currentSession(store, request);
  if (!session) reject("login_required", 401);
  const attempt = store.row(
    "DELETE FROM passkey_enrollments WHERE session=? AND expires>? RETURNING challenge",
    session.key, now(),
  );
  if (!attempt) reject("invalid_passkey", 401);
  const response = unpackCredential(form);
  let verified;
  try {
    verified = await verifyRegistrationResponse({
      response, expectedChallenge: attempt.challenge,
      expectedOrigin: env.ISSUER, expectedRPID: rpId(env),
      requireUserVerification: true, supportedAlgorithmIDs: [-7, -257],
    });
  } catch {
    reject("invalid_passkey", 401);
  }
  if (!verified.verified) reject("invalid_passkey", 401);
  const credential = verified.registrationInfo.credential;
  const saved = store.transaction(() => {
    if (!store.row("SELECT 1 FROM sessions WHERE key=? AND sub=? AND expires>?", session.key, session.sub, now()))
      return false;
    return !!store.row(
      `INSERT INTO passkeys(id,sub,public_key,counter)
        SELECT ?,?,?,? WHERE (SELECT count(*) FROM passkeys WHERE sub=?)<?
        ON CONFLICT(id) DO NOTHING RETURNING id`,
      credential.id, session.sub, new Uint8Array(credential.publicKey).buffer, credential.counter, session.sub, keyLimit,
    );
  });
  if (!saved) reject("passkey_unavailable", 409);
  return json({ enrolled: true });
}

export const passkeyRoutes = new Set(["/passkeys/start", "/passkeys/verify", "/passkeys/register"]);

export async function handlePasskey(store, env, request, path) {
  const form = await readForm(request);
  if (path === "/passkeys/start") {
    await store.scheduleCleanup();
    return startPasskey(store, env, request, form);
  }
  if (path === "/passkeys/verify") return authenticatePasskey(store, env, request, form);
  return registerPasskey(store, env, request, form);
}
