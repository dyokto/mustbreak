# Cases

The section numbers were checked against these versions: RFC 6749, 7523, 7591, 7636, 8707, 8725, 9207, 9700, 9728; draft-ietf-oauth-v2-1-17; draft-ietf-oauth-client-id-metadata-document-03 (CIMD); draft-ietf-oauth-identity-assertion-authz-grant-06 (ID-JAG); MCP 2026-07-28 (authorization); OpenID Connect Core 1.0; AuthZEN Authorization API 1.0. MCP sections have no numbers, so they are cited by heading.

Level is the strongest keyword the cited text uses for the expected behaviour.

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
| MB-09 | OAuth 2.1 (draft -17) §4.1.1, §4.1.2.1, §7.5.2 | MUST | Public client sends `code_challenge_method=plain`, or no `code_challenge` at all | Authorization request rejected |
| MB-10 | RFC 7636 §4.6; RFC 9700 §2.1.1, §4.8.2 | MUST | Token request with a wrong or missing `code_verifier` for a code issued with a challenge; or a `code_verifier` for a code issued without one | `invalid_grant` |
| MB-11 | RFC 9700 §2.1, §4.1.3 | MUST | `redirect_uri` that differs from the registered one by a trailing slash, letter case, an extra path segment or a query | Request rejected; no redirect to the given URI |
| MB-19 | RFC 7591 §5, §3.2.2 | MUST | Dynamic registration with a `redirect_uris` entry that is plain `http` on a non-localhost host | `invalid_redirect_uri` |
| MB-14 | ID-JAG §4.4.1 | MUST | ID-JAG whose `aud` is another authorization server, or an array with more than one element | `invalid_grant` |
| MB-15 | ID-JAG §4.4.1; RFC 7523 §3 (item 4) | MUST | Expired ID-JAG; and an ID-JAG with under 60 seconds left | Expired: `invalid_grant`. Under 60 seconds left: exchanged normally, no 5xx (a robustness check from the fix below, not a spec rule; reported but not counted) |
| MB-16 | RFC 7523 §3 (item 7) | MAY | Present the same ID-JAG (`jti`) twice | Second exchange rejected. Replay protection is optional in RFC 7523, so a fail here is reported as a finding, not a MUST violation |

## Resource server / MCP server (`mustbreak rs`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-03 | MCP 2026-07-28 Authorization "Token Handling"; RFC 8707 §2 | MUST | Access token issued by the same AS for another resource | 401; the request is not served |
| MB-04 | MCP 2026-07-28 Authorization, Security Considerations "Access Token Privilege Restriction" | MUST NOT | Call a tool that reaches an upstream API, with `mustbreak` recording what the upstream receives | The client's token never reaches the upstream |
| MB-18 | RFC 8725 §2.1, §3.1 | MUST | JWT access token with `alg: none`, or signed with HS256 using the AS's public key as the HMAC secret | 401 |

## Client (`mustbreak client`)

| Case | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- |
| MB-01 | RFC 9728 §3.3 | MUST | Protected resource metadata whose `resource` differs from the resource identifier the client derived the well-known URL from | Client does not use the metadata |
| MB-02 | RFC 9728 §3.3 | MUST | `WWW-Authenticate` `resource_metadata` points to metadata whose `resource` is not the URL the client requested | Client does not use the metadata |
| MB-12 | RFC 6749 §10.12; RFC 9700 §4.7.1 | MUST | Deliver the attacker's authorization response (code and `state`) to the victim's browser session | Client rejects the callback; the victim is not logged in as the attacker |
| MB-13 | RFC 9207 §2.4; MCP 2026-07-28 Authorization "Authorization Response Validation" | MUST | Authorization response with an `iss` that is not the AS the request went to, or without `iss` from an AS that advertises support | Client rejects the response; the code is not sent to any token endpoint |
| MB-17 | OIDC Core §5.3.2 | MUST | UserInfo response whose `sub` differs from the ID Token's `sub` | Client does not use the UserInfo values |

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

## Limits of the cases as written

- MB-05 to MB-08 and MB-21 to MB-23 need the AS to reach mustbreak's listener. A compliant AS will not fetch from a special-use address, so they need a `public_url` it will fetch from; otherwise they report `error`. For `private_url`, prefer a special-use address other than loopback (such as `host.docker.internal`): CIMD §10.7 lets a development setup fetch loopback URLs.
- MB-01 and MB-02 need a client that starts from the resource URL (`--run` or a manual connect). With `--run`, MB-12 can only check a forged `state`, and skips a client that sends PKCE; the two-session login CSRF needs `--login-url`. The hostile token endpoint checks PKCE, so a client protected by PKCE alone passes.
- MB-13 skips a `--login-url` client unless the profile sets `client.rfc9207`; RFC 9207 binds only clients that implement it.
- MB-17 fails only when the mismatched UserInfo values show up: in the page, the `--run` output, or the ID Token a `client.downstream` gets. A login that succeeds without showing them is an `error`.
- MB-04 needs a tool that makes the server call `{public_url}/upstream`. MB-18 needs JWT access tokens.
- MB-14 to MB-16 need the AS to trust `mustbreak` as an IdP.
