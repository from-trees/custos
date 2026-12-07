# Custos

Custos is the From Trees identity and OAuth provider. People sign in with a passkey or an emailed six-digit code. A web app can use OpenID Connect to identify a person. An MCP client can ask that person to authorize a connection to one registered resource. Custos runs as a Cloudflare Worker with SQLite-backed Durable Object storage and requires no Cloudflare Access headers or cookies.

## Sign in and manage connections

1. Open Custos directly or choose sign-in in a registered app.
2. Custos tries a passkey first. Use your device unlock or security key to sign in without entering your email. If passkey sign-in is unavailable or cancelled, enter your email address and use the six-digit code. The code lasts ten minutes, allows five attempts and can be requested again after one minute.
   To enroll a passkey, select **Set up a passkey after signing in** on the email-code screen. After Custos verifies the code, complete the device prompt or choose **Continue without a passkey**.
3. For an app or agent, review its name, requested access and resource, then choose **Allow** or **Deny**. Custos remembers approval across sign-ins for that account, app and resource. It asks again when the app requests additional permissions, explicitly requests consent, or you have revoked its access.
4. Open the issuer's home page to review and revoke connections or sign out. Signing out ends the current browser session. Revoking a connection forgets its approval and invalidates its outstanding codes, access tokens and refresh tokens.

| Credential         | Lifetime                                                                    |
| ------------------ | --------------------------------------------------------------------------- |
| Browser session    | Seven days from verification, with no sliding renewal                       |
| Authorization code | Five minutes, single use, bound to client, callback and S256 PKCE challenge |
| OIDC ID token      | Up to five minutes                                                          |
| Access token       | Up to one hour, capped by the grant expiry                                  |
| MCP connection     | Thirty days from authorization, with single-use rotating refresh tokens           |

## Run the checks

Use Node.js 24 and run `npm ci`, then `npm run verify`. The command builds the Worker and runs protocol tests in workerd using Miniflare, SQLite Durable Objects, synthetic signing keys, a test mailbox and a private workspace policy fixture. CI runs the same checks on pull requests.

## Merge sign-in addresses into an existing account

Release app changes that recognize the existing Custos subject with a changed, verified primary email before changing a live account. In the protected Custos production environment, set the optional `CUSTOS_EMAIL_MERGE` secret to JSON with `subject` (the existing Custos UUID to keep), `current` (its current email), `primary` (the unused new email), and `alias` (the additional sign-in address). Find the UUID under **Account ID** after signing in to the surviving Custos account. Only supply mailboxes approved for that account.

After the reviewed release, sign in directly to Custos with the new primary address and enter its emailed code. Custos checks the expected surviving account and applies the change in the same transaction as verification. The surviving subject, consent and grants carry forward. The previous primary and additional alias can both receive their own sign-in codes. If the additional alias had a separate Custos account with no connections or aliases, Custos removes it and revokes its sessions. Set `primary` and `alias` to the same address to promote the unused duplicate’s email to primary while retaining the previous primary as a sign-in alias. With the account owner’s approval, set `revokeDuplicateConnections` to `true` to revoke the duplicate’s grants and remove its consent. Connections on the surviving subject carry forward. A duplicate with additional sign-in aliases requires separate resolution. An occupied primary is accepted only when it is the specified duplicate. The same settings and a repeated verification are safe after the merge. Clear the release input after verifying the change. The aliases are persisted in the identity store.

## Production release

The production issuer is `https://signin.from-trees.com`. Merging into `main` runs the Worker tests and Terraform checks for that commit. GitHub Actions serializes production releases, deploys the tagged Worker with the repository's Wrangler, and verifies the release on the owner-provisioned hostname. Cloudflare provides the custom domain's DNS and TLS certificate. The release checks both discovery documents for the deployed commit, reads the public signing keys, and opens the sign-in page.

Wrangler owns the Worker, version metadata, secrets and SQLite Durable Object migrations. Terraform discovers the active `from-trees.com` zone and its account, then creates or imports the Custos custom domain. The account owner applies this Terraform configuration during bootstrap or domain changes. A fresh Terraform plan adopts an existing Custos attachment and rejects a hostname assigned to another Worker. CI validates the domain configuration with synthetic plans.

Release Credentials first. In its owner console, open **Connected accounts → GitHub deployments** and enroll the Cloudflare provisioning credential once for the account. Authorize `from-trees/custos` and its `.github/workflows/check.yml` production workflow using the repository and owner IDs and the Editor role scoped to the existing Custos Worker. The release job exchanges its GitHub identity for a 30-minute token, uses the returned account for Wrangler, and revokes the token during job cleanup. Other repositories can enroll their own workflow and permissions using the same action. [Credentials enrollment and first-deployment permissions](https://github.com/from-trees/credential-broker/blob/main/docs/github-deployments.md)

For mail, release Credentials with the private `CustosMail` entrypoint. In its owner console, open **Connected accounts → Resend → Manage sending credential**, then save the sending key and verified sender address once. Custos sends code-delivery requests through its `SIGN_IN_MAIL` service binding. Key rotation and disconnection take effect on subsequent deliveries without redeploying Custos. The release also verifies that Credentials can open the enrolled mail credential.

The release generates the initial RSA signing key, stores it as a Worker secret, and initializes an empty client and resource registry. Subsequent releases inherit the signing key and registry. An optional `CUSTOS_REGISTRY` GitHub secret supplies an explicit registry update during app adoption. Add the matching private policy service bindings to Wrangler when onboarding an MCP resource.

## Configure an issuer

Use a dedicated HTTPS origin with no path or trailing slash. The Wrangler configuration defines the Worker and its private `IDENTITY` namespace. One object owns the issuer's accounts, sessions, consents, grants and token digests. Preserve that namespace and the issuer origin across releases. This initial single-object design serializes writes and has one object's throughput and storage limits.

| Setting        | Value                                                                                                       |
| -------------- | ----------------------------------------------------------------------------------------------------------- |
| `ISSUER`       | Exact public HTTPS origin used in discovery, callbacks and ID tokens                                        |
| `SIGN_IN_MAIL` | Private binding to the Credentials service, entrypoint `CustosMail`                                         |
| `SIGNING_JWK`  | Worker secret containing a private RS256 RSA JWK of at least 2048 bits, with a unique `kid`                 |
| `REGISTRY`     | JSON object containing registered clients and resources. Keep the real registry in deployment configuration |
| `POLICY_*`     | Private service binding for each registered resource's delegation policy                                    |

For identity-only operation, the resource list may be empty. For a local interactive session, set the variables in an ignored `.dev.vars`, set `ISSUER=https://localhost:8787`, run a local Credentials Worker with a test credential and verified sender, and run `npx wrangler dev --local --local-protocol https --port 8787`. Trust the local development certificate in the browser. The email fallback delivers the code via email. The test suite intercepts mail outside the Worker.

Here is a sample registry shape. Replace the hash placeholders with base64url-encoded SHA-256 digests of independent, randomly generated 32-byte secrets. Hash the exact secret string that the caller uses for HTTP Basic authentication. Omit `secretHash` on a public OAuth client.

```json
{
  "clients": [
    {
      "id": "example-web",
      "name": "Example app",
      "identity": true,
      "secretHash": "<web client secret digest>",
      "redirectUris": ["https://app.example/callback"],
      "resources": []
    },
    {
      "id": "https://chatgpt.com/oauth/client.json",
      "name": "ChatGPT",
      "identity": false,
      "redirectUris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
      "resources": ["https://app.example/workspaces/oak/mcp"]
    }
  ],
  "resources": [
    {
      "uri": "https://app.example/workspaces/oak/mcp",
      "name": "Oak workspace",
      "scopes": ["jobs:read"],
      "introspectionId": "oak-resource",
      "secretHash": "<resource secret digest>",
      "policyBinding": "POLICY_APP"
    }
  ]
}
```

Registrations are explicit. Custos does not fetch client-supplied metadata documents or expose dynamic registration. The example pre-registers ChatGPT's client identifier and callback as Cabinitron does.

## Integrate a web app

Discover the provider at `/.well-known/openid-configuration`. Start a standard authorization-code flow with `scope=openid`, S256 PKCE, an exact registered callback, a random state and a nonce. Request `email` when the app needs the verified address. Confidential clients authenticate to the token endpoint with HTTP Basic. Public clients send their client ID and use PKCE.

Use an OIDC client library to check the authorization response, state, issuer, ID token signature against the published JWKS, audience, expiry and nonce. Key accounts by the pair `(iss, sub)`. The UserInfo endpoint accepts the OIDC access token as a bearer credential and returns the same subject. An app owns its local roles, workspace membership and account-linking policy. Each app can present Custos native sign-in alongside its workspace's configured provider.

## Integrate an MCP resource

1. Register the MCP client's exact HTTPS redirect and the canonical resource URI with its supported scopes. Use distinct resource URIs and introspection credentials for independently authorized workspaces.
2. On the MCP server, publish OAuth protected-resource metadata with its resource URI and Custos in `authorization_servers`. Return a bearer challenge pointing to that metadata on an unauthenticated request. Custos publishes issuer metadata at `/.well-known/oauth-authorization-server`.
3. The client requests the resource and scopes at authorization, then exchanges the code at `/token` with the same resource, redirect and PKCE verifier.
4. When the person allows access, Custos calls the registered resource's private service binding at `POST /custos/delegation` with JSON containing `issuer`, `subject`, `client_id`, `resource`, and `scopes` (an array). The service resolves that person and checks their authority to delegate **every** requested scope for that specific workspace. Return HTTP 200 with `{"allowed":true}` to approve or `{"allowed":false}` to deny. An unavailable policy service prevents issuance. Expose the policy handler only on the private service binding.
5. For each API request, the resource calls `POST /introspect` with a form-encoded `token` and its own HTTP Basic credentials. Require an active token, the expected issuer and audience, and the scope required for the operation. Recheck the application's current connection and workspace restrictions. The response identifies the **agent connection** in `sub`, the consenting human in `delegated_by`, and the software client in `client_id`. Other resources receive `{"active":false}`.
6. Refresh via `grant_type=refresh_token`. Serialize refreshes and store the new refresh token before the next refresh. Presenting a spent refresh token invalidates the entire connection. Users can revoke in Custos and clients can revoke at `/revoke`.

The connection has its own identity after consent. Application-specific membership changes, permission management, upstream workspace identity providers and existing-account migration belong to the adopting apps. Custos v1 authenticates agents through human-approved delegation.

Protocol references: [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization), [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html).

## Enroll Métis

The Métis web client is `metis-web`. ChatGPT uses the separately registered public client `metis-chatgpt` and can request `metis:operate` for `https://metis-mcp.from-trees.com/mcp`. Custos checks authority with the private `POLICY_METIS` service binding. The binding carries the `custosDelegation` property that selects the policy handler in the Métis UI Worker.

Set the Custos production environment variable `CUSTOS_METIS_REGISTRATION` to JSON with `webHash`, `inspectorHash`, and `chatgptRedirectUris`. The two hashes are base64url-encoded SHA-256 digests of the distinct client and introspection secrets. Register the exact HTTPS callback supplied by the Métis ChatGPT connector. The release adds these registrations alongside the existing private registry. Raw client credentials belong in protected runtime storage. See the [Métis enrollment and cutover guide](https://github.com/noahpeters/metis/blob/main/docs/custos.md).

## Enroll FTOPS

Set the Custos production environment variable `CUSTOS_FTOPS_CLIENT_SECRET_HASH` to the base64url-encoded SHA-256 digest of the exact private FTOPS web client secret string. The release appends the confidential `ftops-web` identity client with callback `https://ops.from-trees.com/auth/callback/custos`. Existing clients and MCP resources carry forward. Store the raw credential and identity mappings in protected FTOPS Worker configuration. [FTOPS workspace sign-in](https://github.com/noahpeters/ftops/blob/main/docs/workspace-sign-in.md)

## Enroll Cabinitron

Set the Custos release variable `CUSTOS_CABINITRON_CLIENT_SECRET_HASH` to the base64url-encoded SHA-256 digest of the private Cabinitron web client secret. The release adds the confidential `cabinitron-web` identity client for the exact callback `https://cabinitron.com/api/auth/oidc/callback`. Store the original secret in Cabinitron's protected `CUSTOS_CLIENT_SECRET` binding.
