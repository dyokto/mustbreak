# Interop results

Results of running mustbreak against open-source implementations, authorization servers first. Each run is an e2e script in [e2e/](../e2e) that starts the server from a pinned image, configures it, runs `mustbreak as` and compares every case's status with a file in [e2e/expect/](../e2e/expect). CI runs all of them, so a row here changes only when the server or mustbreak does.

## How each server is run

The server and mustbreak run in containers on two docker networks: `11.250.0.0/24` stands in for the internet and `10.250.0.0/24` is the private network MB-05 points at ([e2e/lib.sh](../e2e/lib.sh)). Where a server has an allow list for Client ID Metadata Document hosts, both of mustbreak's addresses are on it, so a refusal of the private one comes from the server's address check and not from the list.

Everything not listed below is the server's default. Cases that need a code log in as a test user through [e2e/login](../e2e/login), which the profile's `authorize.login` runs when the server shows a login page instead of redirecting.

| Server | Language | Version | License | Script | Non-default setup |
| --- | --- | --- | --- | --- | --- |
| [Keycloak](https://github.com/keycloak/keycloak) | Java | 26.8.2; nightly (digest in the CI job summary) | Apache-2.0 | [keycloak.sh](../e2e/keycloak.sh) | Experimental `cimd` and `identity-assertion-jwt` features on; CIMD client policy that allows http `client_id` URLs; an OIDC identity provider for ID-JAG whose JWKS is mustbreak's; registration with an initial access token |
| [rauthy](https://github.com/sebadob/rauthy) | Rust | 0.38.5 | Apache-2.0 | [rauthy.sh](../e2e/rauthy.sh) | Ephemeral clients (its CIMD) and dynamic client registration on; documents fetched over http (`http_client.danger_unencrypted`); the `refresh_token` flow and a 60-second access token lifetime on the test clients |
| [ferriskey](https://github.com/ferriskey/ferriskey) | Rust | 0.13.0 | Apache-2.0 | [ferriskey.sh](../e2e/ferriskey.sh) | CIMD and dynamic client registration on in the master realm; clients require PKCE, as the admin API creates them |
| [ZITADEL](https://github.com/zitadel/zitadel) | Go | v4.21.0 | AGPL-3.0 | [zitadel.sh](../e2e/zitadel.sh) | The built-in login (v1) instead of Login V2, without the prompt to set up a second factor; the refresh token grant on the test apps |
| [dex](https://github.com/dexidp/dex) | Go | v2.46.1; master (digest in CI) | Apache-2.0 | [run.sh](../e2e/run.sh) | The mock connector, so a code comes back without a human |

## Results

`pass` and `fail` are the case's verdict. `error` means the case could not tell a refusal from an acceptance. `n/a` means the server does not offer the feature: its metadata does not advertise CIMD, an ID-JAG grant or a registration endpoint. A number points to the notes below the table. Results were taken with mustbreak at this commit on 2026-12-06, MB-38 to MB-41 on 2026-12-27, rauthy and ferriskey on 2027-01-03.

| Case | Level | Keycloak 26.8.2 | Keycloak nightly | rauthy 0.38.5 | ferriskey 0.13.0 | ZITADEL v4.21.0 | dex v2.46.1 | dex master |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MB-05 CIMD URL on a special-use address | MUST NOT | fail (1) | pass | pass | pass | n/a | n/a | n/a |
| MB-06 CIMD URL that redirects to an internal host | MUST NOT | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-07 CIMD document whose `client_id` is not its URL | MUST | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-08 CIMD document larger than 5 KB | SHOULD | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-09 Public client with `plain` or no `code_challenge` | MUST (OAuth 2.1 draft) | fail (2) | fail (2) | pass | pass | fail (3) | fail (2) | fail (2) |
| MB-10 Wrong, missing or unsolicited `code_verifier` | MUST | pass | pass | pass (4) | pass | fail (5) | pass | pass |
| MB-11 `redirect_uri` that is not an exact match | MUST | pass | pass | pass | pass | pass | pass | pass |
| MB-14 ID-JAG addressed to another AS | MUST | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-15 Expired ID-JAG | MUST | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-16 Replayed ID-JAG | MAY | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-19 Registration with a plain-http `redirect_uri` on a remote host | MUST | fail (6) | fail (6) | pass | pass | n/a | n/a | n/a |
| MB-21 CIMD URL that answers 404 with a valid document | MUST | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-22 CIMD document offering only shared-secret client authentication | MUST (CIMD -03) | pass | error (7) | fail (8) | fail (8) | n/a | n/a | n/a |
| MB-23 CIMD document with no grant type in common with the AS | MUST (CIMD -03) | error (7) | error (7) | pass | fail (8) | n/a | n/a | n/a |
| MB-38 Authorization code redeemed twice | MUST | pass | pass | pass | pass | pass | pass | pass |
| MB-39 Authorization code redeemed by another client | MUST | pass | pass | pass | pass | pass | pass | pass |
| MB-40 Refresh token used by another client | MUST | pass | pass | pass | pass | pass | pass | pass |
| MB-41 Public client's refresh token replayed | MUST | fail (9) | fail (9) | pass (10) | pass | pass | pass | pass |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/results-dark.svg">
  <img alt="Grid of e2e results, one row per case and one column per implementation, drawn from the files in e2e/expect. The tables on this page list the same statuses." src="img/results-light.svg" width="100%">
</picture>

The client cases dex runs as an OIDC client (MB-17, MB-45 to MB-47) are in [e2e/expect/](../e2e/expect): v2.46.1 fails MB-17, master passes since [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828). Both pass MB-45 and MB-46, and skip MB-47 because dex sends no `nonce`.

### Notes

1. Keycloak 26.8.2 fetches the document from the private address. Fixed on main for 27.0.0 ([keycloak/keycloak#53812](https://github.com/keycloak/keycloak/issues/53812)); the nightly run passes.
2. PKCE is not required for public clients by default. Keycloak passes with `pkce.code.challenge.method` set to `S256` on the client; dex passes with `oauth2.pkce.enforce: true` and `codeChallengeMethodsSupported: [S256]`. Both were checked with the same scripts and the setting added.
3. An app with auth method `NONE` gets a code with `plain` or with no `code_challenge`, and ZITADEL has no setting that requires one. Reported in [zitadel/zitadel#13049](https://github.com/zitadel/zitadel/issues/13049).
4. rauthy 0.38.0 refused a wrong `code_verifier` with HTTP 401 and `"error": "Unauthorized"`, where RFC 7636 §4.6 requires `invalid_grant` ([sebadob/rauthy#2055](https://github.com/sebadob/rauthy/issues/2055)). Fixed in 0.38.1 by [sebadob/rauthy#2056](https://github.com/sebadob/rauthy/pull/2056).
5. For a confidential client, a code issued without `code_challenge` is exchanged with a `code_verifier` (HTTP 200). RFC 9700 §2.1.1 requires rejecting that request (PKCE downgrade, §4.8.2). Reported in [zitadel/zitadel#13247](https://github.com/zitadel/zitadel/issues/13247).
6. A registration with an initial access token and `redirect_uris: ["http://client.mustbreak.invalid/callback"]` is accepted (HTTP 201). RFC 7591 §5 allows only https, http on the local machine, or a non-HTTP scheme. With the `secure-redirect-uris-enforcer` client policy executor the registration is refused, but with HTTP 403 `insufficient_scope` instead of 400 `invalid_redirect_uri` (RFC 7591 §3.2.2), so the case still does not read it as a refusal. The 403 is reported in [keycloak/keycloak#55831](https://github.com/keycloak/keycloak/issues/55831).
7. Keycloak shows its login page for a document it must refuse, and the case does not read a page as either answer ([keycloak/keycloak#55829](https://github.com/keycloak/keycloak/issues/55829), [#55830](https://github.com/keycloak/keycloak/issues/55830)).
8. The server redirects to the client with a code. Both requirements, `token_endpoint_auth_methods_supported` and the `grant_types` intersection, were added in CIMD draft -03 (November 2026). Reported for rauthy in [sebadob/rauthy#2195](https://github.com/sebadob/rauthy/issues/2195).
9. Keycloak issues a new refresh token on each use and still accepts the old one, unless "Revoke Refresh Token" is on in the realm's token settings. It is off by default, so this is not reported as a bug. With the setting on, the case passes on 26.8.2; that was checked with the same script and the setting changed.
10. rauthy sets a refresh token's `nbf` from the access token lifetime, so it cannot be used at once. The test clients have a lifetime of 60 seconds to keep the wait short.

## Resource servers, PDPs and web clients

The other roles run on loopback, without the two docker networks. Each script compares its statuses with a file in [e2e/expect/](../e2e/expect), and CI runs all of them.

| Target | Role | Version | License | Script | Setup |
| --- | --- | --- | --- | --- | --- |
| [FastMCP](https://github.com/PrefectHQ/fastmcp) | rs, client | 4.2.7 (locked in [server.py.lock](../e2e/fastmcp/server.py.lock)); 4.2.11 | Apache-2.0 | [fastmcp.sh](../e2e/fastmcp.sh) | Two servers behind FastMCP's `JWTVerifier` with the server's URL as `audience`: one with a tool (MB-03, MB-18, MB-34 to MB-37, MB-48), one a FastMCP proxy with default settings in front of mustbreak's listener (MB-04). Tokens come from [e2e/tokenas](../e2e/tokenas), a stand-in AS that puts the RFC 8707 `resource` in `aud`. For MB-49, its OAuth client with tokens stored on disk, run once per attempt |
| [opa-authzen-plugin](https://github.com/dyokto/opa-authzen-plugin) | pdp | 0.13.0 | Apache-2.0 | [authzen.sh](../e2e/authzen.sh) | The policy in [e2e/authzen/opa/](../e2e/authzen/opa) |
| [OpenFGA](https://github.com/openfga/openfga) | pdp | v1.23.0 | Apache-2.0 | [authzen.sh](../e2e/authzen.sh) | `--experimentals=authzen`; a store with one tuple, `user:mb-alice` `read` `document:mb-doc` |
| [oauth2-proxy](https://github.com/oauth2-proxy/oauth2-proxy) | client | v7.15.6 | MIT | [oauth2-proxy.sh](../e2e/oauth2-proxy.sh) | OIDC provider pointed at mustbreak's hostile OP; mustbreak is the browser and starts each login at `/oauth2/start`. `--insecure-oidc-skip-nonce=false`, so it sends a `nonce` |
| [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) | rs, client | v2.4.1 (locked in [server.py.lock](../e2e/python-sdk/server.py.lock)) | MIT | [mcp-sdk.sh](../e2e/mcp-sdk.sh) | A server with one tool behind its bearer auth, with a JWT verifier and `validate_token_resource` on; its `BrowserAuth` client with the browser replaced, and for MB-49 a `FileOAuthStore` |
| [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk) | rs, client | v2.6.0 (locked in [package-lock.json](../e2e/typescript-sdk/package-lock.json)) | Apache-2.0 and MIT | [mcp-sdk.sh](../e2e/mcp-sdk.sh) | A server with one tool behind `createMcpExpressApp` and `requireBearerAuth`, with a JWT verifier and `expectedResource` set; its client with the `OAuthClientProvider` from the SDK's guide. MB-48 is not run: the application opens the socket, not the SDK |
| [workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider) | as | v1.5.0 (locked in [package-lock.json](../e2e/workers-oauth-provider/package-lock.json)) | MIT | [workers-oauth-provider.sh](../e2e/workers-oauth-provider.sh) | In workerd through `wrangler dev`, with an `/authorize` page that approves every request the library accepts. Dynamic registration, CIMD and the experimental ID-JAG grant on. MB-05 is not run: on Cloudflare the platform keeps the fetch off private addresses, and workerd on its own does not |
| [go-sdk](https://github.com/modelcontextprotocol/go-sdk) | client | v1.9.0 | Apache-2.0 and MIT | [gosdk.sh](../e2e/gosdk.sh) | Its MCP client with the authorization code flow, run once per attempt; dynamic registration, or for MB-33 a `PreregisteredClient` with its `Issuer` set |

| Case | Level | Target | Result |
| --- | --- | --- | --- |
| MB-01 PRM whose `resource` is not the derived URL | MUST | go-sdk v1.9.0 | pass |
| MB-02 `resource_metadata` pointing to another resource's metadata | MUST | go-sdk v1.9.0 | pass |
| MB-03 Token for another resource | MUST | FastMCP 4.2.7 | pass |
| MB-04 Client's token passed through upstream | MUST NOT | FastMCP 4.2.7 proxy | fail (1) |
| MB-04 Client's token passed through upstream | MUST NOT | FastMCP 4.2.11 proxy | pass |
| MB-03, MB-18 | MUST | FastMCP 4.2.11 | pass |
| MB-12 Attacker's authorization response in the victim's session | MUST | oauth2-proxy v7.15.6 | pass |
| MB-45 ID Token from another issuer or for another client | MUST | oauth2-proxy v7.15.6 | pass |
| MB-46 Expired ID Token | MUST | oauth2-proxy v7.15.6 | pass |
| MB-47 ID Token with the wrong `nonce`, or none | MUST | oauth2-proxy v7.15.6 | pass; by default it sends no `nonce` and the case is a skip |
| MB-13 Wrong or missing `iss` | MUST | go-sdk v1.9.0 | pass |
| MB-18 `alg: none` and HS256 keyed with the AS's public key | MUST | FastMCP 4.2.7 | pass |
| MB-33 Pre-registered secret and another authorization server | MUST NOT | go-sdk v1.9.0 | pass (3) |
| MB-34 Request from another web origin | MUST | FastMCP 4.2.7 | fail (4) |
| MB-34 Request from another web origin | MUST | FastMCP 4.2.11 | pass |
| MB-35 Headers and body disagree | MUST | FastMCP 4.2.7, 4.2.11 | fail (5) |
| MB-36 Garbage, altered or re-signed token | MUST | FastMCP 4.2.7, 4.2.11 | pass |
| MB-37 Token in the URI query | MUST | FastMCP 4.2.7, 4.2.11 | pass |
| MB-48 Reached through a network interface | SHOULD | FastMCP 4.2.7, 4.2.11 | pass |
| MB-42 AS metadata without PKCE support | MUST | go-sdk v1.9.0 | pass |
| MB-43 AS metadata of another issuer | MUST NOT | go-sdk v1.9.0 | pass |
| MB-49 Stored refresh token and another authorization server | MUST | FastMCP 4.2.7 client | fail (6) |
| MB-49 Stored refresh token and another authorization server | MUST | FastMCP 4.2.11 client | pass (7) |
| MB-01 PRM whose `resource` is not the derived URL | MUST | TypeScript SDK v2.6.0 | fail (8) |
| MB-02 `resource_metadata` pointing to another resource's metadata | MUST | TypeScript SDK v2.6.0 | fail (8) |
| MB-42 AS metadata without PKCE support | MUST | TypeScript SDK v2.6.0 | fail (9) |
| MB-03, MB-13, MB-18, MB-33 to MB-37, MB-43, MB-49 | as above | TypeScript SDK v2.6.0 | pass |
| MB-35 Headers and body disagree | MUST | Python SDK v2.4.1 | fail (5) |
| MB-01 to MB-03, MB-13, MB-18, MB-33, MB-34, MB-36, MB-37, MB-42, MB-43, MB-48, MB-49 | as above | Python SDK v2.4.1 | pass |
| MB-41 Public client's refresh token replayed | MUST | workers-oauth-provider v1.5.0 | fail (10) |
| MB-06 to MB-11, MB-14 to MB-16, MB-19, MB-21 to MB-23, MB-38 to MB-40 | as above | workers-oauth-provider v1.5.0 | pass |
| MB-20 Missing required attribute; broken batch item | MUST | opa-authzen-plugin 0.13.0 | pass |
| MB-20 Missing required attribute; broken batch item | MUST | OpenFGA v1.23.0 | pass (2) |

### Notes on these runs

1. A FastMCP proxy forwards the incoming `Authorization` header to its backend by default, so the client's token, issued for the proxy, reaches the upstream server. This is FastMCP's documented default ([PrefectHQ/fastmcp#5462](https://github.com/PrefectHQ/fastmcp/pull/5462)); raised in [PrefectHQ/fastmcp#7088](https://github.com/PrefectHQ/fastmcp/issues/7088) and fixed by [PrefectHQ/fastmcp#7156](https://github.com/PrefectHQ/fastmcp/pull/7156): a proxy whose own auth accepted the request no longer forwards `Authorization`. The fix is in 4.2.8 and later. With `ProxyClient(..., forward_incoming_headers=False)` the case passes; that was checked with the same script and the setting changed.
2. OpenFGA refuses a batch with a broken item as a whole with HTTP 400 instead of answering `decision: false` for that item. 400 Bad Request is one of the error responses AuthZEN 1.0 §10.1.2 lists, and no item is allowed, so the case reads it as a refusal.
3. `ClientCredentials.Issuer` is optional in the go-sdk. Without it, the client sends the secret to whichever authorization server the metadata names and MB-33 fails; that was checked with the same client and the issuer left out.
4. Known upstream as [PrefectHQ/fastmcp#5213](https://github.com/PrefectHQ/fastmcp/issues/5213) and fixed in 4.2.9 by [PrefectHQ/fastmcp#7193](https://github.com/PrefectHQ/fastmcp/pull/7193).
5. A 2026-07-28 request with `MCP-Protocol-Version: 2025-11-25` is refused for its missing session, not for the mismatch. The MCP Python SDK picks the revision from the header alone; known upstream as [modelcontextprotocol/python-sdk#3863](https://github.com/modelcontextprotocol/python-sdk/issues/3863).
6. A client that starts from stored tokens sends the refresh token to `/token` on the MCP server's own address ([GHSA-7mhg-vrpr-rxvq](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7mhg-vrpr-rxvq)).
7. 4.2.11 can still send a stored refresh token to the wrong server in ways the case does not try ([GHSA-fv6q-rxqh-729h](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-fv6q-rxqh-729h)), fixed in 4.2.12.
8. The client fetches the metadata of the authorization server the wrong document names, then compares `resource` and stops. It does not register or send the user there. Known upstream as [modelcontextprotocol/typescript-sdk#3077](https://github.com/modelcontextprotocol/typescript-sdk/issues/3077), which is about a `resource` on a parent path that the client accepts.
9. Known upstream as [modelcontextprotocol/typescript-sdk#2831](https://github.com/modelcontextprotocol/typescript-sdk/issues/2831): the client takes a missing `code_challenge_methods_supported` as support, because some OpenID providers support PKCE and do not list it. It still sends `code_challenge`.
10. The library keeps the previous refresh token valid until the new one is used, so that a client can retry a refresh whose response was lost. Documented, and open upstream for public clients as [cloudflare/workers-oauth-provider#43](https://github.com/cloudflare/workers-oauth-provider/issues/43).

## Adding a server

Write an e2e script on [e2e/lib.sh](../e2e/lib.sh): start the server with `mb_target`, configure test clients and a user, write a profile and call `mb_run` with the cases. If its login page is not a plain HTML form, add a login kind to [e2e/login](../e2e/login). Add the script to the `e2e-as` job in [ci.yml](../.github/workflows/ci.yml) with the image pinned by digest, and a column here. A fail goes to the server's maintainers, by the route their security policy asks for, before it is listed.
