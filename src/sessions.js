import { now, redirect, SESSION_SECONDS, sessionKey, setCookie } from "./http.js";

export async function currentSession(store, request) {
  return store.row(
    "SELECT s.*,u.email FROM sessions s JOIN users u ON u.sub=s.sub WHERE s.key=? AND s.expires>?",
    await sessionKey(request),
    now(),
  );
}

export function recordSession(store, key, sub, time, returnTo) {
  store.sql.exec(
    "INSERT INTO sessions(key,sub,issued,expires,resume) VALUES (?,?,?,?,?)",
    key, sub, time, time + SESSION_SECONDS, returnTo,
  );
}

export const sessionHeaders = (token) => ({
  "Set-Cookie": setCookie(token, SESSION_SECONDS),
});

export function signedIn(returnTo, token) {
  return redirect(returnTo, sessionHeaders(token));
}
