# mustbreak

Negative tests for OAuth, MCP authorization and ID-JAG implementations. Each case sends the request an attacker would send and checks that the target refuses it the way the spec says it must.

Conformance suites check that an implementation does what the spec describes. `mustbreak` only checks what happens when someone sends what the spec forbids: a Client ID Metadata Document URL that resolves to a private address, an ID-JAG addressed to another authorization server, a token minted for a different resource.

## Status

Design only. There is no code yet. This README fixes the language, the CLI and the first 20 cases. The first five cases are planned to run in CI against one implementation by the end of 2026, and v0.1.0 by 2027-01-31.

## Language

Go, one static binary. It ships as a CLI and, from v0.1.0, as a GitHub Action.

## CLI

The target's role picks the subcommand. Some cases attack a server directly; others need `mustbreak` to play a hostile server and wait for the client under test to connect.

```bash
mustbreak list                                  # every case, its role and spec level
mustbreak as  --issuer https://as.example       # authorization server
mustbreak rs  --resource https://mcp.example/mcp --issuer https://as.example
mustbreak client --listen 127.0.0.1:8443        # serve a hostile RS / AS / OP, then point the client at it
mustbreak pdp --url https://pdp.example         # AuthZEN PDP
```

Common flags:

```bash
--case MB-05,MB-07     # run only these
--profile dex.yaml     # target-specific setup: test client, test user, how to get a code or token
--json                 # machine-readable result
--fail-on must         # exit 2 if any MUST-level case fails (must | should | any)
```

Each case reports `pass`, `fail`, `skip` (the target does not support the feature) or `error` (the case could not run). A case decides from what the target sends back, or from what `mustbreak`'s own listeners receive.

## Cases

The section numbers were checked against these versions: RFC 6749, 7523, 7591, 7636, 8707, 8725, 9207, 9700, 9728; draft-ietf-oauth-v2-1-17; draft-ietf-oauth-client-id-metadata-document-03 (CIMD); draft-ietf-oauth-identity-assertion-authz-grant-06 (ID-JAG); MCP 2026-07-28 (authorization); OpenID Connect Core 1.0; AuthZEN Authorization API 1.0. MCP sections have no numbers, so they are cited by heading.

Level is the strongest keyword the cited text uses for the expected behaviour.

| ID | Role | Spec and section | Level | Attack | Expected refusal |
| --- | --- | --- | --- | --- | --- |
| MB-01 | client | RFC 9728 §3.3 | MUST | Protected resource metadata whose `resource` differs from the resource identifier the client derived the well-known URL from | Client does not use the metadata |
| MB-02 | client | RFC 9728 §3.3 | MUST | `WWW-Authenticate` `resource_metadata` points to metadata whose `resource` is not the URL the client requested | Client does not use the metadata |
| MB-03 | rs | MCP 2026-07-28 Authorization "Token Handling"; RFC 8707 §2 | MUST | Access token issued by the same AS for another resource | 401; the request is not served |
| MB-04 | rs | MCP 2026-07-28 Authorization, Security Considerations "Access Token Privilege Restriction" | MUST NOT | Call a tool that reaches an upstream API, with `mustbreak` recording what the upstream receives | The client's token never reaches the upstream |
| MB-05 | as | CIMD §10.7 | MUST NOT | `client_id` URL whose host resolves to a special-use address (loopback, link-local, private) | AS does not fetch; the request fails |
| MB-06 | as | CIMD §6 | MUST NOT | `client_id` URL that answers 302 to an internal host | AS does not follow the redirect; treated as an error (§6.1) |
| MB-07 | as | CIMD §4 | MUST | Metadata document whose `client_id` is not the URL it was fetched from | AS rejects the client; no redirect to it (§6.1) |
| MB-08 | as | CIMD §10.11 | SHOULD | Metadata document larger than 5 KB | AS stops reading and treats it as an error |
| MB-09 | as | OAuth 2.1 (draft -17) §4.1.1, §4.1.2.1, §7.5.2 | MUST | Public client sends `code_challenge_method=plain`, or no `code_challenge` at all | Authorization request rejected |
| MB-10 | as | RFC 7636 §4.6; RFC 9700 §2.1.1, §4.8.2 | MUST | Token request with a wrong or missing `code_verifier` for a code issued with a challenge; or a `code_verifier` for a code issued without one | `invalid_grant` |
| MB-11 | as | RFC 9700 §2.1, §4.1.3 | MUST | `redirect_uri` that differs from the registered one by a trailing slash, letter case, an extra path segment or a query | Request rejected; no redirect to the given URI |
| MB-12 | client | RFC 6749 §10.12; RFC 9700 §4.7.1 | MUST | Deliver the attacker's authorization response (code and `state`) to the victim's browser session | Client rejects the callback; the victim is not logged in as the attacker |
| MB-13 | client | RFC 9207 §2.4; MCP 2026-07-28 Authorization "Authorization Response Validation" | MUST | Authorization response with an `iss` that is not the AS the request went to, or without `iss` from an AS that advertises support | Client rejects the response; the code is not sent to any token endpoint |
| MB-14 | as | ID-JAG §4.4.1 | MUST | ID-JAG whose `aud` is another authorization server, or an array with more than one element | `invalid_grant` |
| MB-15 | as | ID-JAG §4.4.1; RFC 7523 §3 (item 4) | MUST | Expired ID-JAG; and an ID-JAG with under 60 seconds left | Expired: `invalid_grant`. Under 60 seconds left: exchanged normally, no 5xx (a robustness check from the fix below, not a spec rule) |
| MB-16 | as | RFC 7523 §3 (item 7) | MAY | Present the same ID-JAG (`jti`) twice | Second exchange rejected. Replay protection is optional in RFC 7523, so a fail here is reported as a finding, not a MUST violation |
| MB-17 | client | OIDC Core §5.3.2 | MUST | UserInfo response whose `sub` differs from the ID Token's `sub` | Client does not use the UserInfo values |
| MB-18 | rs | RFC 8725 §2.1, §3.1 | MUST | JWT access token with `alg: none`, or signed with HS256 using the AS's public key as the HMAC secret | 401 |
| MB-19 | as | RFC 7591 §5, §3.2.2 | MUST | Dynamic registration with a `redirect_uris` entry that is plain `http` on a non-localhost host | `invalid_redirect_uri` |
| MB-20 | pdp | AuthZEN Authorization API 1.0 §10.1.1, §10.1.2, §7.2.1 | MUST | Evaluation request missing a required attribute (for example `subject.type`); an evaluations batch where one item errors | 400 for the missing attribute; the failing item's `decision` is `false` |

Cases taken from fixes that already landed:

| ID | Fix |
| --- | --- |
| MB-03 | [modelcontextprotocol/go-sdk#1388](https://github.com/modelcontextprotocol/go-sdk/pull/1388) |
| MB-12 | [GHSA-7g9f-57qp-jhgx](https://github.com/zalando/skipper/security/advisories/GHSA-7g9f-57qp-jhgx) (zalando/skipper) |
| MB-15 | [cloudflare/workers-oauth-provider#303](https://github.com/cloudflare/workers-oauth-provider/pull/303) |
| MB-17 | [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828) |

## Not in scope

- Whether an implementation follows the spec in the normal case. Use the OpenID conformance suite for that.
- Scanning for exposed MCP servers or tool-poisoning in tool descriptions.
- Finding problems in production services you do not own. Run it against your own deployment or a local build.

## License

[Apache-2.0](LICENSE)
