import { digest, reject } from "./http.js";

function httpsAddress(raw) {
  const u = new URL(raw);
  if (
    u.protocol !== "https:" ||
    u.username ||
    u.password ||
    u.hash ||
    u.href !== raw
  )
    throw Error("Invalid registered URI");
}
function indexed(rows, key) {
  const map = new Map();
  for (const row of rows) {
    if (!row[key] || map.has(row[key])) throw Error("Invalid registry");
    map.set(row[key], row);
  }
  return map;
}
export function registry(env) {
  const config = JSON.parse(env.REGISTRY);
  // Enroll Métis independently of the existing private registry.
  if (env.METIS_REGISTRATION) {
    const registration = JSON.parse(env.METIS_REGISTRATION);
    const resource = "https://metis-mcp.from-trees.com/mcp";
    if (!/^[\w-]{43}$/.test(registration.webHash ?? "") ||
        !/^[\w-]{43}$/.test(registration.inspectorHash ?? "") ||
        registration.webHash === registration.inspectorHash ||
        !Array.isArray(registration.chatgptRedirectUris) || !registration.chatgptRedirectUris.length ||
        registration.chatgptRedirectUris.some(uri => new URL(uri).origin !== "https://chatgpt.com" ||
          uri.includes("*") || new URL(uri).search ||
          !/^\/(?:connector_platform_oauth_redirect|connector\/oauth\/[a-zA-Z0-9_-]+(?:\/callback)?)$/.test(new URL(uri).pathname))) {
      throw Error("Invalid Métis registration");
    }
    config.clients.push(
      { id: "metis-web", name: "Métis", identity: true,
        redirectUris: ["https://metis.from-trees.com/auth/callback"], resources: [], secretHash: registration.webHash },
      { id: "metis-chatgpt", name: "ChatGPT for Métis", identity: false,
        redirectUris: registration.chatgptRedirectUris, resources: [resource] },
    );
    config.resources.push({ uri: resource, name: "Métis", scopes: ["metis:operate"], policyBinding: "POLICY_METIS",
      introspectionId: "metis-mcp", secretHash: registration.inspectorHash });
  }
  if (env.FTOPS_CLIENT_SECRET_HASH) {
    if (!/^[\w-]{43}$/.test(env.FTOPS_CLIENT_SECRET_HASH))
      throw Error("Invalid FTOPS client registration");
    config.clients.push({
      id: "ftops-web",
      name: "FTOPS",
      identity: true,
      redirectUris: ["https://ops.from-trees.com/auth/callback/custos"],
      resources: [],
      secretHash: env.FTOPS_CLIENT_SECRET_HASH,
    });
  }
  if (env.CABINITRON_CLIENT_SECRET_HASH) {
    if (!/^[\w-]{43}$/.test(env.CABINITRON_CLIENT_SECRET_HASH))
      throw Error("Invalid Cabinitron client registration");
    config.clients.push({
      id: "cabinitron-web",
      name: "Cabinitron",
      identity: true,
      redirectUris: ["https://cabinitron.com/api/auth/oidc/callback"],
      resources: [],
      secretHash: env.CABINITRON_CLIENT_SECRET_HASH,
    });
  }
  if (env.ISSUER === "https://signin.from-trees.com") {
    config.clients.push({
      id: "email-explorer-web",
      name: "From Trees Webmail",
      identity: true,
      redirectUris: [
        "https://ee.from-trees.com/api/v1/auth/custos/callback",
        "https://mail.from-trees.com/api/v1/auth/custos/callback",
      ],
      resources: [],
    });
  }
  const clients = indexed(config.clients, "id");
  const resources = indexed(config.resources, "uri");
  const inspectors = indexed(config.resources, "introspectionId");
  for (const r of resources.values()) {
    httpsAddress(r.uri);
    if (
      !/^POLICY_[A-Z0-9_]+$/.test(r.policyBinding || "") ||
      !/^[\w-]{43}$/.test(r.secretHash) ||
      !r.name ||
      !Array.isArray(r.scopes) ||
      !r.scopes.length ||
      r.scopes.some(
        (s) =>
          !/^[a-zA-Z0-9:_./-]+$/.test(s) || ["openid", "email"].includes(s),
      )
    )
      throw Error("Invalid resource");
  }
  for (const c of clients.values()) {
    if (
      !c.name ||
      !Array.isArray(c.redirectUris) ||
      !c.redirectUris.length ||
      typeof c.identity !== "boolean" ||
      !Array.isArray(c.resources) ||
      c.resources.some((r) => !resources.has(r)) ||
      (c.secretHash !== undefined && !/^[\w-]{43}$/.test(c.secretHash))
    )
      throw Error("Invalid client");
    c.redirectUris.forEach(httpsAddress);
  }
  return { clients, resources, inspectors };
}
function basic(request) {
  const value = request.headers.get("Authorization");
  if (!value) return null;
  const match = /^Basic ([A-Za-z0-9+/]+=*)$/i.exec(value);
  if (match) {
    try {
      const decoded = atob(match[1]);
      const i = decoded.indexOf(":");
      if (i > 0) {
        const unescape = (s) => decodeURIComponent(s.replaceAll("+", " "));
        return [unescape(decoded.slice(0, i)), unescape(decoded.slice(i + 1))];
      }
    } catch {
      /* malformed credentials */
    }
  }
  reject("invalid_client", 401);
}
async function matches(value, expected) {
  if (!value || !expected) return false;
  const bytes = new TextEncoder();
  return crypto.subtle.timingSafeEqual(
    bytes.encode(await digest(value)),
    bytes.encode(expected),
  );
}
export async function authenticateClient(reg, request, form) {
  if (Object.hasOwn(form, "client_secret")) reject("invalid_request");
  const auth = basic(request);
  const id = auth ? auth[0] : form.client_id;
  const client = reg.clients.get(id);
  if (!client || (form.client_id && form.client_id !== id))
    reject("invalid_client", 401);
  if (
    client.secretHash
      ? !auth || !(await matches(auth[1], client.secretHash))
      : auth
  )
    reject("invalid_client", 401);
  return client;
}
export async function authenticateResource(reg, request) {
  const auth = basic(request);
  const resource = auth && reg.inspectors.get(auth[0]);
  if (!resource || !(await matches(auth[1], resource.secretHash)))
    reject("invalid_client", 401);
  return resource;
}
