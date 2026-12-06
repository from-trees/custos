import { importJWK, SignJWT } from "jose";
import { json, now } from "./http.js";

export function signing(env) {
  const jwk = JSON.parse(env.SIGNING_JWK);
  if (
    jwk.kty !== "RSA" ||
    !jwk.kid ||
    !jwk.d ||
    (jwk.alg && jwk.alg !== "RS256")
  )
    throw Error("Invalid signing key");
  const { kty, kid, n, e } = jwk;
  return { jwk, publicKey: { kty, kid, n, e, alg: "RS256", use: "sig" } };
}
export async function idToken(env, grant, email) {
  const { jwk } = signing(env);
  const claims = { auth_time: grant.auth_time };
  if (grant.nonce) claims.nonce = grant.nonce;
  if (grant.scope.split(" ").includes("email"))
    Object.assign(claims, { email, email_verified: true });
  const time = now();
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: jwk.kid })
    .setSubject(grant.sub)
    .setAudience(grant.client)
    .setIssuer(env.ISSUER)
    .setIssuedAt(time)
    .setExpirationTime(Math.min(time + 300, grant.expires))
    .sign(await importJWK(jwk, "RS256"));
}
export function metadata(env, reg) {
  const i = env.ISSUER;
  return json({
    issuer: i,
    authorization_endpoint: i + "/authorize",
    token_endpoint: i + "/token",
    userinfo_endpoint: i + "/userinfo",
    jwks_uri: i + "/jwks",
    revocation_endpoint: i + "/revoke",
    introspection_endpoint: i + "/introspect",
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
    introspection_endpoint_auth_methods_supported: ["client_secret_basic"],
    authorization_response_iss_parameter_supported: true,
    code_challenge_methods_supported: ["S256"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    scopes_supported: [
      ...new Set([
        "openid",
        "email",
        ...Array.from(reg.resources.values()).flatMap((r) => r.scopes),
      ]),
    ],
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
      "email",
      "email_verified",
    ],
    request_uri_parameter_supported: false,
    request_parameter_supported: false,
  });
}
