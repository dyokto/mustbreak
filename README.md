<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/mustbreak.png" width="96" alt="mustbreak">

# mustbreak

[![CI](https://github.com/dyokto/mustbreak/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/mustbreak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dyokto/mustbreak)](https://github.com/dyokto/mustbreak/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Does your implementation reject requests when the specification requires it? mustbreak reports negative test results for OAuth, MCP authorization, ID-JAG and AuthZEN. Each case cites the requirement behind the expected result.

## Install

```bash
brew install kanywst/tap/mustbreak
```

```bash
go install github.com/dyokto/mustbreak@latest
```

Prebuilt binaries for macOS and Linux are on the [releases page](https://github.com/dyokto/mustbreak/releases), with SBOMs, cosign signatures and build provenance (`gh attestation verify <file> -R dyokto/mustbreak`). Docs site: <https://dyokto.github.io/mustbreak/>.

mustbreak moved from `kanywst/mustbreak` to `dyokto/mustbreak` on 2026-12-03. Releases up to v0.1.1 use the module path `github.com/kanywst/mustbreak` and verify with `-R kanywst/mustbreak`.

## Read a report

For example, a report with two passes, one skip and one error confirms two cases. The other two still need review.

| Result | What it tells you | Next step |
| --- | --- | --- |
| `pass` | The observed response met this case's expectation. | Record the case and implementation version. |
| `fail` | The result differed from the expectation. | Compare the recorded result with the cited requirement. |
| `skip` | The case did not apply or a prerequisite was missing. | Document whether the case applies to this release. |
| `error` | The case could not establish a result. | Keep it separate from passes and failures. |

Keep all four counts in CI summaries. The JSON report uses `mustbreak.results/v1`. See [scope and limits](#what-it-does-not-check) and [release notes](https://github.com/dyokto/mustbreak/releases) before comparing versions. Only the [latest release](SECURITY.md#supported-versions) receives fixes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="mustbreak list prints all 23 cases with their role and spec level. mustbreak as runs MB-09, MB-10 and MB-11 against a deliberately broken local authorization server: all three FAIL, with the requests that got through; against the fixed server all three PASS. mustbreak pdp then fails a local AuthZEN PDP that evaluates incomplete requests and passes one that answers them with 400." src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> mustbreak is before 1.0: flags, the profile format and the `--json` output may change between minor releases.

## Try it

On loopback, against the AuthZEN PDP from the test fixtures, started so that it evaluates requests it must refuse:

```bash
git clone --depth 1 https://github.com/dyokto/mustbreak && cd mustbreak
go run ./e2e/pdp --fail-open --listen 127.0.0.1:8181 &
mustbreak pdp --url http://127.0.0.1:8181
```

MB-20 fails and lists each incomplete request that got a decision instead of 400. The [quick start](docs/quickstart.md) continues with the same PDP refusing, then an MCP client.

## What gets sent

Conformance suites check that an implementation does what the spec describes. mustbreak only checks what happens when someone sends what the spec forbids.

| Target | Cases | What gets sent |
| --- | --- | --- |
| OAuth / OIDC authorization server | 14 | PKCE downgrades, inexact `redirect_uri`, hostile Client ID Metadata Documents (private addresses, redirects, 404, oversize, wrong `client_id`), ID-JAGs that are expired, replayed or for another AS, plain-http registration |
| MCP server / resource server | 3 | A token for another resource, `alg: none` and HS256 key confusion, token passthrough to an upstream API |
| MCP client, OAuth web client | 5 | Metadata for another resource, a swapped authorization response (login CSRF), a wrong `iss`, a UserInfo `sub` that is not the ID Token's |
| AuthZEN PDP | 1 | Requests missing a required attribute, a batch with a broken item |

Run it against your own deployment or a local build, never against services you do not own.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.svg">
  <img alt="Server cases: mustbreak sends a forbidden request to your authorization server, MCP server or AuthZEN PDP and reads its answer. Client cases: your MCP client or web app connects to mustbreak, which plays a hostile authorization server, resource server or OpenID provider and sends a forbidden answer. pass means the target refused as the spec requires, FAIL means it accepted what the spec forbids, error means the honest attempt that runs first did not work, so a refusal would prove nothing." src="docs/img/how-it-works-light.svg" width="100%">
</picture>

## Results against real implementations

CI runs the cases against 10 open-source implementations, 13 builds in all, on every push. Each run compares every status with a file in [e2e/expect/](e2e/expect), and the grid below is drawn from those files ([e2e/matrix](e2e/matrix)), so it shows what CI last confirmed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/results-dark.svg">
  <img alt="Grid of e2e results, one row per case and one column per implementation. Authorization servers: Keycloak 26.8.2 and nightly, rauthy 0.38.2, ferriskey 0.12.0, ZITADEL v4.21.0, dex v2.46.1 and master. MCP server: FastMCP 4.2.7 and main. Clients: go-sdk v1.9.0 and oauth2-proxy v7.15.6. AuthZEN PDPs: opa-authzen-plugin 0.13.0 and OpenFGA v1.23.0. The full list of statuses is in docs/interop.md." src="docs/img/results-light.svg" width="100%">
</picture>

How each target is set up, every status, and the notes behind each fail: [docs/interop.md](docs/interop.md).

## Bugs found

Reported from mustbreak runs:

| Status | Project | Case | What happened |
| --- | --- | --- | --- |
| **fixed** on main | FastMCP 4.2.7 | MB-04 | A proxy with auth forwards the client's `Authorization` header to its backend ([fastmcp#7088](https://github.com/PrefectHQ/fastmcp/issues/7088), fix [#7156](https://github.com/PrefectHQ/fastmcp/pull/7156)) |
| **fixed** in 0.38.1 | rauthy 0.38.0 | MB-10 | A wrong `code_verifier` gets 401 `Unauthorized` instead of `invalid_grant` ([rauthy#2055](https://github.com/sebadob/rauthy/issues/2055), fix [#2056](https://github.com/sebadob/rauthy/pull/2056)) |
| open | ZITADEL v4.21.0 | MB-10 | Exchanges a code issued without `code_challenge` when a `code_verifier` is sent, a PKCE downgrade ([zitadel#13247](https://github.com/zitadel/zitadel/issues/13247)) |
| open | Keycloak 26.8.2, nightly | MB-22, MB-23 | Shows its login page for Client ID Metadata Documents it must refuse ([keycloak#55829](https://github.com/keycloak/keycloak/issues/55829), [#55830](https://github.com/keycloak/keycloak/issues/55830)) |
| open | Keycloak 26.8.2 | MB-19 | Registers a plain-http `redirect_uri` on a remote host; the client policy that refuses it answers 403 `insufficient_scope` ([keycloak#55831](https://github.com/keycloak/keycloak/issues/55831)) |

The other fails in the grid were known before:

| Case | Target | What happened |
| --- | --- | --- |
| MB-05 | Keycloak 26.8.2 | Fetched a Client ID Metadata Document from a private address. Fixed for 27.0.0 ([keycloak#53812](https://github.com/keycloak/keycloak/issues/53812)); nightly passes |
| MB-09 | Keycloak, ZITADEL, dex | PKCE is not required for public clients by default. Keycloak and dex pass once configured; ZITADEL has no setting ([zitadel#13049](https://github.com/zitadel/zitadel/issues/13049)) |
| MB-22, MB-23 | rauthy, ferriskey | Requirements added in CIMD draft -03 (November 2026), newer than these releases |
| MB-17 | dex v2.46.1 | Used UserInfo claims whose `sub` differs from the ID Token's (dex as an OIDC client). Fixed in [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828) |

Found something with mustbreak? A PR that adds it here is welcome.

## Use

Pick the subcommand by what you are testing:

| You are testing | Command | mustbreak |
| --- | --- | --- |
| An OAuth / OIDC authorization server | `mustbreak as --issuer https://as.example --profile as.yaml` | sends forbidden requests |
| An MCP server or other resource server | `mustbreak rs --resource https://mcp.example/mcp --profile rs.yaml` | sends forbidden tokens |
| An MCP client | `mustbreak client --run 'my-client connect {url}'` | is the hostile MCP server and AS; runs your client once per attempt |
| A web app that logs in with OAuth / OIDC | `mustbreak client --login-url 'https://app.example/login'` | is the hostile OP and the browser |
| An AuthZEN PDP | `mustbreak pdp --url https://pdp.example` | sends incomplete requests |

`mustbreak list` prints every case with its role and level. Common flags:

```bash
--case MB-05,MB-07     # run only these
--profile dex.yaml     # target-specific setup: test clients, how to get a code or token
--json                 # machine-readable result (schema mustbreak.results/v1)
--fail-on must         # exit 2 if a MUST-level case fails or cannot run (must | should | any)
-v                     # print the evidence for every case
--cacert ca.pem        # trust this CA for the target instead of the system roots
--cert c.pem --key k.pem  # present a client certificate (mutual TLS)
```

Each case reports `pass`, `fail`, `skip` (the target does not support the feature, or the profile does not give what the case needs) or `error` (the case could not run). A case decides from what the target sends back, or from what mustbreak's own listeners receive. Where a pass could come from a broken setup, the case first runs an honest attempt (the right `code_verifier`, a valid token, honest metadata) and reports `error` if that does not work.

### Profile

A profile tells mustbreak how to drive the target. Only what the selected cases need has to be there. [e2e/dex-as.yaml](e2e/dex-as.yaml) is a working one for dex; [e2e/](e2e) has the rest.

```yaml
issuer: http://127.0.0.1:5556/dex
public_client:       { id: mb-public, redirect_uri: https://client.example/callback }
confidential_client: { id: mb-confidential, secret: "...", redirect_uri: https://client.example/callback }
authorize:
  params: { connector_id: mock }   # extra query parameters, so a code comes back without a human
  follow_hosts: []                 # other hosts the login may redirect through
  login: { run: "./login form {url}" }   # logs in when the AS shows a login page; prints where it redirected

listen: 0.0.0.0:9443               # mustbreak's own listener (CIMD documents, ID-JAG JWKS, MB-04 upstream)
public_url: https://mb.example     # how the target reaches it
private_url: https://host.docker.internal:9443   # the same listener under a special-use address (MB-05)

idjag: { issuer: https://idp.example, key: idp.pem, subject: alice }   # the IdP the AS trusts
registration: { initial_access_token: "..." }

resource: https://mcp.example/mcp
rs:
  tokens: { valid: "...", other_resource: "..." }   # or fetched with client_credentials and `resource`
  upstream: { tool: fetch, arguments: { url: "https://mb.example/upstream" } }

client:
  rfc9207: true                    # a web client that implements RFC 9207 (MB-13)
  downstream: { token_url: https://dex.example/token, id: app, secret: "...", redirect_uri: https://app.example/cb }   # for a client that is itself an AS (MB-17)

pdp: { url: https://pdp.example, subject: { type: user, id: alice }, resource: { type: doc, id: "1" }, action: { name: read } }
```

### GitHub Action

```yaml
- uses: dyokto/mustbreak@v0.1.3
  with:
    version: v0.1.3
    args: as --profile .github/mustbreak.yaml --fail-on must
```

## Cases

Level is the strongest keyword the cited spec text uses. [docs/cases.md](docs/cases.md) has, for every case, the RFC or spec section it enforces, the refusal it expects, and the spec versions the sections were checked against.

### Authorization server (`mustbreak as`), 14 cases

| Case | Level | Attack |
| --- | --- | --- |
| MB-05 | MUST NOT | `client_id` URL whose host resolves to a special-use address (loopback, link-local, private) |
| MB-06 | MUST NOT | `client_id` URL that answers 302 to an internal host |
| MB-07 | MUST | Metadata document whose `client_id` is not the URL it was fetched from |
| MB-08 | SHOULD | Metadata document larger than 5 KB |
| MB-21 | MUST | `client_id` URL that answers 404 with an otherwise valid metadata document |
| MB-22 | MUST | Metadata document whose `token_endpoint_auth_methods_supported` lists only `client_secret_basic` and `client_secret_post` |
| MB-23 | MUST | Metadata document whose `grant_types` has nothing in common with the AS's |
| MB-09 | MUST | Public client sends `code_challenge_method=plain`, or no `code_challenge` at all |
| MB-10 | MUST | Token request with a wrong or missing `code_verifier` for a code issued with a challenge; or a `code_verifier` for a code issued without one |
| MB-11 | MUST | `redirect_uri` that differs from the registered one by a trailing slash, letter case, an extra path segment or a query |
| MB-19 | MUST | Dynamic registration with a `redirect_uris` entry that is plain `http` on a non-localhost host |
| MB-14 | MUST | ID-JAG whose `aud` is another authorization server, or an array with more than one element |
| MB-15 | MUST | Expired ID-JAG; and an ID-JAG with under 60 seconds left |
| MB-16 | MAY | Present the same ID-JAG (`jti`) twice |

### Resource server / MCP server (`mustbreak rs`), 3 cases

| Case | Level | Attack |
| --- | --- | --- |
| MB-03 | MUST | Access token issued by the same AS for another resource |
| MB-04 | MUST NOT | Call a tool that reaches an upstream API, with `mustbreak` recording what the upstream receives |
| MB-18 | MUST | JWT access token with `alg: none`, or signed with HS256 using the AS's public key as the HMAC secret |

### Client (`mustbreak client`), 5 cases

| Case | Level | Attack |
| --- | --- | --- |
| MB-01 | MUST | Protected resource metadata whose `resource` differs from the resource identifier the client derived the well-known URL from |
| MB-02 | MUST | `WWW-Authenticate` `resource_metadata` points to metadata whose `resource` is not the URL the client requested |
| MB-12 | MUST | Deliver the attacker's authorization response (code and `state`) to the victim's browser session |
| MB-13 | MUST | Authorization response with an `iss` that is not the AS the request went to, or without `iss` from an AS that advertises support |
| MB-17 | MUST | UserInfo response whose `sub` differs from the ID Token's `sub` |

### AuthZEN PDP (`mustbreak pdp`), 1 case

| Case | Level | Attack |
| --- | --- | --- |
| MB-20 | MUST | Evaluation request missing a required attribute (for example `subject.type`); an evaluations batch where one item errors |

Cases taken from fixes that already landed: MB-03 ([modelcontextprotocol/go-sdk#1388](https://github.com/modelcontextprotocol/go-sdk/pull/1388)), MB-12 ([GHSA-7g9f-57qp-jhgx](https://github.com/zalando/skipper/security/advisories/GHSA-7g9f-57qp-jhgx), zalando/skipper), MB-15 ([cloudflare/workers-oauth-provider#303](https://github.com/cloudflare/workers-oauth-provider/pull/303)), MB-17 ([dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828)).

## What it does not check

- Whether an implementation follows the spec in the normal case. Use the OpenID conformance suite for that.
- Scanning for exposed MCP servers or tool-poisoning in tool descriptions.
- Finding problems in production services you do not own. Run it against your own deployment or a local build.

Limits of the cases as written:

- MB-05 to MB-08 and MB-21 to MB-23 need the AS to reach mustbreak's listener. A compliant AS will not fetch from a special-use address, so they need a `public_url` it will fetch from; otherwise they report `error`. For `private_url`, prefer a special-use address other than loopback (such as `host.docker.internal`): CIMD §10.7 lets a development setup fetch loopback URLs.
- MB-01 and MB-02 need a client that starts from the resource URL (`--run` or a manual connect). With `--run`, MB-12 can only check a forged `state`, and skips a client that sends PKCE; the two-session login CSRF needs `--login-url`. The hostile token endpoint checks PKCE, so a client protected by PKCE alone passes.
- MB-13 skips a `--login-url` client unless the profile sets `client.rfc9207`; RFC 9207 binds only clients that implement it.
- MB-17 fails only when the mismatched UserInfo values show up: in the page, the `--run` output, or the ID Token a `client.downstream` gets. A login that succeeds without showing them is an `error`.
- MB-04 needs a tool that makes the server call `{public_url}/upstream`. MB-18 needs JWT access tokens.
- MB-14 to MB-16 need the AS to trust `mustbreak` as an IdP.

## License

[Apache-2.0](LICENSE)
