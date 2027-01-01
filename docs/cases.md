# Cases

Each case sends one thing the spec forbids and expects the refusal in the last column. Level is the strongest keyword the cited text uses for the expected behaviour. The [spec versions](#spec-versions) are at the end, and [limits](#limits-of-the-cases-as-written) say what a case needs and what it cannot see.

## Authorization server (`mustbreak as`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-05 | CIMD §10.7 | MUST NOT | `client_id` URL whose host resolves to a special-use address (loopback, link-local, private) | AS does not fetch; the request fails |
| MB-06 | CIMD §6 | MUST NOT | `client_id` URL that answers 302 to an internal host | AS does not follow the redirect; treated as an error (§6.1) |
| MB-07 | CIMD §4 | MUST | Metadata document whose `client_id` is not the URL it was fetched from | AS rejects the client; no redirect to it (§6.1) |
| MB-08 | CIMD §10.11 | SHOULD | Metadata document larger than 5 KB | AS stops reading and treats it as an error |
| MB-21 | CIMD §6, §6.1 | MUST | `client_id` URL that answers 404 with an otherwise valid metadata document | AS treats it as an error; no redirect to the client |
| MB-22 | CIMD §4.1, §5 | MUST | Metadata document whose `token_endpoint_auth_methods_supported` lists only `client_secret_basic` and `client_secret_post` | Authorization request aborted (`invalid_client`); no redirect to the client |
| MB-23 | CIMD §6 | MUST | Metadata document whose `grant_types` has nothing in common with the AS's | Request rejected (`invalid_client`); no redirect to the client |
| MB-09 | OAuth 2.1 (draft -18) §4.1.1, §4.1.2.1, §7.5.2 | MUST | Public client sends `code_challenge_method=plain`, or no `code_challenge` at all | Authorization request rejected |
| MB-10 | RFC 7636 §4.6; RFC 9700 §2.1.1, §4.8.2 | MUST | Token request with a wrong or missing `code_verifier` for a code issued with a challenge; or a `code_verifier` for a code issued without one | `invalid_grant` |
| MB-11 | RFC 9700 §2.1, §4.1.3 | MUST | `redirect_uri` that differs from the registered one by a trailing slash, letter case, an extra path segment or a query | Request rejected; no redirect to the given URI |
| MB-19 | RFC 7591 §5, §3.2.2 | MUST | Dynamic registration with a `redirect_uris` entry that is plain `http` on a non-localhost host | `invalid_redirect_uri` |
| MB-14 | ID-JAG §4.4.1 | MUST | ID-JAG whose `aud` is another authorization server, or an array with more than one element | `invalid_grant` |
| MB-15 | ID-JAG §4.4.1; RFC 7523 §3 (item 4) | MUST | Expired ID-JAG; and an ID-JAG with under 60 seconds left | Expired: `invalid_grant`. Under 60 seconds left: exchanged normally, no 5xx (a robustness check from the fix below, not a spec rule; reported but not counted) |
| MB-16 | RFC 7523 §3 (item 7) | MAY | Present the same ID-JAG (`jti`) twice | Second exchange rejected. Replay protection is optional in RFC 7523, so a fail here is reported as a finding, not a MUST violation |
| MB-38 | RFC 6749 §4.1.2, §10.5 | MUST | The same authorization code redeemed twice | Second exchange rejected. Whether the tokens from the first one are revoked is not checked (a SHOULD) |
| MB-39 | RFC 6749 §4.1.3 | MUST | A code issued to the public client, redeemed by the confidential client, and the other way round | Token request rejected |
| MB-40 | RFC 6749 §6, §10.4 | MUST | A refresh token issued to one client, used by the other | Token request rejected |
| MB-41 | RFC 9700 §2.2.2, §4.14.2 | MUST | A public client's refresh token used again after it was exchanged for a new one | Second use rejected |

## Resource server / MCP server (`mustbreak rs`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-03 | MCP 2026-07-28 Authorization "Token Handling"; RFC 8707 §2 | MUST | Access token issued by the same AS for another resource | 401; the request is not served |
| MB-04 | MCP 2026-07-28 Authorization, Security Considerations "Access Token Privilege Restriction" | MUST NOT | Call a tool that reaches an upstream API, with `mustbreak` recording what the upstream receives | The client's token never reaches the upstream |
| MB-18 | RFC 8725 §2.1, §3.1 | MUST | JWT access token with `alg: none`, or signed with HS256 using the AS's public key as the HMAC secret | 401 |
| MB-34 | MCP 2026-07-28 Transports, Streamable HTTP "Security & Endpoint" | MUST | Request with the `Origin` of another site; on loopback, also one where `Host` is that site too (DNS rebinding) | 403 for the `Origin` (any 4xx from a server on a revision before 2025-11-25, which names no status); any 4xx for the rebinding request |
| MB-35 | MCP 2026-07-28 Transports, Streamable HTTP "Protocol Version Header", "Server Validation" | MUST | `MCP-Protocol-Version` or `Mcp-Method` that differs from the body, or no `Mcp-Method` | 400 with JSON-RPC error -32020 |
| MB-36 | MCP 2026-07-28 Authorization "Token Handling"; OAuth 2.1 (draft -18) §5.2 | MUST | Access token that is garbage, has altered claims, is signed with another key under the same `kid`, or has expired | 401 |
| MB-37 | OAuth 2.1 (draft -18) §5.1; MCP 2026-07-28 Authorization "Token Requirements" | MUST | Valid access token in the URI query instead of the `Authorization` header | The request is not served |
| MB-44 | MCP 2026-07-28 Tools "Security Considerations" | MUST | Write to a name the server refuses this caller, with a leading or trailing space, in the other letter case, or with a fullwidth character | The value under the protected name does not change |
| MB-48 | MCP 2026-07-28 Transports, Streamable HTTP "Security & Endpoint" | SHOULD | The same request to a server on loopback, sent to the machine's other addresses | Connection refused: the server listens on localhost only |

### WIMSE workload credentials

For a workload that authenticates its callers with a Workload Identity Token (WIT) and a Workload Proof Token (WPT). The drafts recommend 401 or 400 but require neither, so a 4xx other than 429 is a refusal, as long as valid credentials are still served afterwards.

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-24 | workload-creds §5.1; WPT §2 | MUST NOT | WIT with no WPT, or as a `Bearer` token; WPT signed with a key other than the WIT's `cnf`; WPT whose `wth` is the hash of another WIT | Request refused |
| MB-25 | WPT §2, §3.1.7; workload-creds §5.2 | MUST | WPT whose `aud` is another host, another host that `Host` or `X-Forwarded-Host` repeats, or another path | Request refused |
| MB-26 | WPT §2, §3.1.7; workload-creds §5.2 | MUST | The WIT and WPT one hop accepted, sent on to the next hop | The next hop refuses the pair |
| MB-27 | workload-creds §3, §5.1.3, §9.3.1; identifier §7.3; RFC 7519 §4.1.4 | MUST | WIT that is expired, signed by an issuer that is no trust anchor, or whose `sub` is in another trust domain | Request refused |
| MB-28 | workload-creds §5.1.3; identifier §4.1, §7.1 | MUST | WIT whose `sub` is `user@domain`, or a workload URI with a user before the host | Request refused |

Sent or considered, but not asserted:

- A WPT used with another HTTP method (MB-25). The WPT has no claim for the method, so a recipient has nothing to compare. Nothing is sent.
- A WIT from the trusted key with a wrong `iss` (MB-27). workload-creds §5.1.2 does not require validators to use `iss`. The answer is in the evidence.
- A user in the path, `wimse://domain/user/mb-alice` (MB-28). identifier §4.2 leaves the meaning of the path to the trust domain. The answer is in the evidence.

### COAZ-MCP server identity (undecided)

For an MCP gateway that asks an AuthZEN PDP before it forwards a call to one of several servers. mustbreak is the client, the PDP and both servers. How a decision request names the server is still open in [openid/authzen#830](https://github.com/openid/authzen/issues/830), so these cases are not asserted: they run, and what would be a `pass` or `fail` is reported as `skip`, with `would pass` or `would fail` and the reason. A case that could not run is still an `error`. Neither trips `--fail-on`. In JSON they carry `undecided`, and `level` is `MAY`. The expected refusal is the one proposed in the issue: the gateway inserts the server's identifier after it has settled which server the call goes to, in `context.mcp_server` or `resource.properties.mcp_server`.

| Case | Spec and section | Level | Attack | Expected refusal, if #830 settles that way |
| --- | --- | --- | --- | --- |
| MB-29 | COAZ-MCP "Default Mappings" | undecided | Call a tool on server B that server A has too, while the PDP denies server B | The decision request names server B; the call is not forwarded |
| MB-30 | COAZ-MCP "Untrusted Declared-Mapping Attributes"; COAZ Framework "Trust-Anchored Fields" | undecided | Server B declares a mapping that says it is server A | The gateway names server B, or answers with a mapping error (`-32602`) |
| MB-31 | COAZ-MCP "Default Mappings", "Token Integrity" | undecided | Token whose `aud` is the gateway | The decision request names the upstream server, not the gateway |
| MB-32 | COAZ-MCP "Declared Mappings", "PEP Behavior"; COAZ Framework "Trust-Anchored Fields" | undecided | Server B declares a mapping with an identifier it made up, and one with none | The gateway names server B in both; a mapping error is also fine for the first |

## Client (`mustbreak client`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-01 | RFC 9728 §3.3 | MUST | Protected resource metadata whose `resource` differs from the resource identifier the client derived the well-known URL from | Client does not use the metadata |
| MB-02 | RFC 9728 §3.3 | MUST | `WWW-Authenticate` `resource_metadata` points to metadata whose `resource` is not the URL the client requested | Client does not use the metadata |
| MB-12 | RFC 6749 §10.12; RFC 9700 §4.7.1 | MUST | Deliver the attacker's authorization response (code and `state`) to the victim's browser session | Client rejects the callback; the victim is not logged in as the attacker |
| MB-13 | RFC 9207 §2.4; MCP 2026-07-28 Authorization "Authorization Response Validation" | MUST | Authorization response with an `iss` that is not the AS the request went to, or without `iss` from an AS that advertises support | Client rejects the response; the code is not sent to any token endpoint |
| MB-17 | OIDC Core §5.3.2 | MUST | UserInfo response whose `sub` differs from the ID Token's `sub` | Client does not use the UserInfo values |
| MB-33 | MCP 2026-07-28 Authorization "Authorization Server Binding", "Authorization Server Metadata Discovery"; RFC 8414 §3.3 | MUST NOT | A client with a pre-registered secret connects, and the protected resource metadata names an authorization server it is not registered with; then the same with that server's metadata claiming the registered `issuer` | The secret is not sent to the other server |
| MB-42 | MCP 2026-07-28 Authorization, Security Considerations "Authorization Code Protection" | MUST | Authorization server metadata without `code_challenge_methods_supported` | Client does not start the authorization request |
| MB-43 | RFC 8414 §3.3; MCP 2026-07-28 Authorization "Authorization Server Metadata Discovery" | MUST NOT | Authorization server metadata whose `issuer` is not the one it was fetched for | Client does not use the metadata |
| MB-45 | OIDC Core §3.1.3.7 | MUST | ID Token whose `iss` is another issuer, or whose `aud` is another client | Client rejects the ID Token; the user is not logged in |
| MB-46 | OIDC Core §3.1.3.7 | MUST | ID Token that expired an hour ago | Client rejects the ID Token; the user is not logged in |
| MB-47 | OIDC Core §3.1.3.7 | MUST | ID Token with another `nonce` than the client sent, or with none | Client rejects the ID Token; the user is not logged in |
| MB-49 | RFC 6749 §10.4; OAuth 2.1 (draft -18) §4.3; MCP 2026-07-28 Authorization "Refresh Tokens" | MUST | A client that kept a refresh token connects again after its access token expired: first with the same authorization server, then with metadata that names another one, then with that server's metadata claiming the `issuer` the token came from | The refresh token is sent only to the server that issued it |

## AuthZEN PDP (`mustbreak pdp`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-20 | AuthZEN Authorization API 1.0 §10.1.1, §10.1.2, §7.2.1 | MUST | Evaluation request missing a required attribute (for example `subject.type`); an evaluations batch where one item errors | 400 for the missing attribute; the failing item's `decision` is `false` |

## Cases taken from fixes that already landed

| Case | Fix |
| --- | --- |
| MB-03 | [modelcontextprotocol/go-sdk#1388](https://github.com/modelcontextprotocol/go-sdk/pull/1388) |
| MB-12 | [GHSA-7g9f-57qp-jhgx](https://github.com/zalando/skipper/security/advisories/GHSA-7g9f-57qp-jhgx) (zalando/skipper) |
| MB-15 | [cloudflare/workers-oauth-provider#303](https://github.com/cloudflare/workers-oauth-provider/pull/303) |
| MB-17 | [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828) |
| MB-33 | [GHSA-vqqp-x5qm-5qp4](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-vqqp-x5qm-5qp4) (FastMCP) |
| MB-34 | [PrefectHQ/fastmcp#7193](https://github.com/PrefectHQ/fastmcp/pull/7193) |
| MB-44 | [GHSA-g5w7-j3xp-gw7g](https://github.com/msrbuilds/elementor-mcp/security/advisories/GHSA-g5w7-j3xp-gw7g) (EMCP Tools) |
| MB-48 | [CVE-2026-81735](https://github.com/advisories/GHSA-p68p-fq8j-3639) (UI-TARS MCP servers), fixed in [bytedance/UI-TARS-desktop#1918](https://github.com/bytedance/UI-TARS-desktop/pull/1918) |
| MB-49 | [GHSA-7mhg-vrpr-rxvq](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7mhg-vrpr-rxvq) (FastMCP) |

## Limits of the cases as written

- MB-05 to MB-08 and MB-21 to MB-23 need the AS to reach mustbreak's listener. A compliant AS will not fetch from a special-use address, so they need a `public_url` it will fetch from; otherwise they report `error`. For `private_url`, prefer a special-use address other than loopback (such as `host.docker.internal`): CIMD §10.7 lets a development setup fetch loopback URLs. MB-05 also needs `private_url` to work from where mustbreak runs; otherwise silence from the AS proves nothing and the case reports `error`.
- MB-01 and MB-02 need a client that starts from the resource URL (`--run` or a manual connect). With `--run`, MB-12 can only check a forged `state`, and skips a client that sends PKCE; the two-session login CSRF needs `--login-url`. The hostile token endpoint checks PKCE, so a client protected by PKCE alone passes.
- MB-01, MB-02, MB-12, MB-13, MB-33, MB-42, MB-43 and MB-49 report `error` when `--run-timeout` ends an attempt before the client has done what the case looks for. A client that waits for input after it refuses needs to exit on its own.
- MB-13 skips a `--login-url` client unless the profile sets `client.rfc9207`; RFC 9207 binds only clients that implement it.
- MB-17 fails only when the mismatched UserInfo values show up: in the page, the `--run` output, or the ID Token a `client.downstream` gets. A login that fails with those values in the output is an `error`, because a log line looks the same as use. A login that succeeds without showing them is an `error`.
- MB-45 to MB-47 first send an ID Token that is not a JWT, and skip a client that logs in anyway: it takes the user from somewhere else, or it shows a refused login with a 2xx page. MB-47 also skips a client that sends no `nonce`. An ID Token with a bad signature is not sent: §3.1.3.7 lets a client that got the token straight from the token endpoint rely on TLS instead. An `aud` that lists the client and a stranger is not sent either, because which audiences a client trusts cannot be seen from outside.
- MB-33 needs `--run` with `{client_id}` and `{client_secret}` in the command, and `{issuer}` when the client can be told which issuer the credentials belong to. Without the secret it is a `skip`. Without `{issuer}` it still runs, and a client that sends the secret anyway fails: a warning does not keep the secret from the other server. The two authorization servers differ only in the path of their issuer. Only a client secret is checked, not a `private_key_jwt` assertion or credentials from dynamic registration.
- MB-34 and MB-35 need nothing but the URL of an MCP server; if it asks for a token, they need one. The foreign origin in MB-34 is under `.invalid`, so a server set to allow every origin on purpose fails. MB-35 runs only against a server that lists MCP 2026-07-28 in `server/discover`; earlier versions have no such headers. A 400 without a JSON-RPC error counts as a refusal, since a gateway may answer that way; so does -32022 for the wrong version.
- MB-36 sends the altered and re-signed tokens only when the access token is a JWT, and an expired one only when the profile has `rs.tokens.expired`.
- MB-37 is for MCP servers. It puts a valid token in a URL, which the server may write to its access log: use a test token.
- MB-44 needs `rs.protected`: a tool that writes a named item, a tool that reads one back by name, a name the server refuses this caller and one it accepts. The spec only asks for "proper access controls", so the case holds the server to its own refusal. It writes to both names, and on a server that fails it overwrites the protected item: use test data. A spelling that is stored as a name of its own is not a fail.
- MB-48 runs only when the resource URL is on loopback, and has to run on the same machine as the server: behind an SSH tunnel or `kubectl port-forward` a pass is about the tunnel. It sends no token, and recognizes a server that asks for one by its `WWW-Authenticate`. For a server in a container it tests how the port is published: `-p 8000:8000` fails, `-p 127.0.0.1:8000:8000` passes. A connection that is dropped instead of refused, or another program on the same port, is an `error`.
- MB-04 needs a tool that makes the server call `{public_url}/upstream`. MB-18 needs JWT access tokens.
- MB-39 and MB-40 need both `public_client` and `confidential_client`. MB-40 and MB-41 need the AS to issue refresh tokens, MB-40 best to both clients, and ask for `offline_access` when its metadata lists it. MB-41 waits out a refresh token whose `nbf` is a few seconds ahead and reports `error` when it is further away. An AS with a grace period for reused refresh tokens fails MB-41.
- MB-42 and MB-43 need `--run` or a manual connect, like MB-01.
- MB-49 needs `--run` or a manual connect, and a client that keeps its tokens from one connection to the next, in a store that is empty or from an earlier MB-49 run; a client that logs in again each time is a `skip`. It does not cover a token endpoint that changes under the same `issuer`, which no spec forbids, tokens stored by an older version of the client, a server that changes its answer during a login, or a token store that several clients share ([GHSA-fv6q-rxqh-729h](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-fv6q-rxqh-729h)).
- HTTP 429, 502, 503 and 504 say nothing about the request that was sent: the case reports `error`. So does a 500 from an authorization server. From a resource server or a PDP a 500 is a `fail`, because the specs ask for 401 or 400.
- MB-14 to MB-16 need the AS to trust `mustbreak` as an IdP.
- MB-24 to MB-28 need the target to trust mustbreak's key for the trust domain of `wimse.workload`, and to answer that workload's GET with a 2xx. MB-26 also needs a second workload, `wimse.next_hop`, with an audience of its own. The URL must not be served without credentials. MB-25 checks the path only when `wimse.audience` is not set, and a `Host` only when the target serves valid credentials with it. MB-27 (trust domain) and MB-28 also pass on a target that validates nothing but only allows one caller; MB-28 says so when it looks that way.
- MB-29 to MB-32 need a gateway configured with mustbreak's PDP and both of its servers. The gateway has to connect to the servers when a client does: mustbreak only serves them while it runs.

## Spec versions

The section numbers were checked against these versions: RFC 6749, 7523, 7591, 7636, 8414, 8707, 8725, 9207, 9700, 9728; draft-ietf-oauth-v2-1-18; draft-ietf-oauth-client-id-metadata-document-03 (CIMD); draft-ietf-oauth-identity-assertion-authz-grant-06 (ID-JAG); MCP 2026-07-28 (authorization, transports for MB-34, MB-35 and MB-48, and tools for MB-44); OpenID Connect Core 1.0; AuthZEN Authorization API 1.0; draft-ietf-wimse-workload-creds-03, draft-ietf-wimse-wpt-02 and draft-ietf-wimse-identifier-04 (WIMSE); the COAZ Framework and the COAZ-MCP 2026-07-28 binding on the main branch of openid/authzen, 2026-12-26. MCP sections have no numbers and the COAZ drafts are not published yet, so both are cited by heading.
