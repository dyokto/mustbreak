<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/mustbreak.png" width="96" alt="mustbreak">
<!-- /site:skip -->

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
  <img alt="mustbreak list --role rs prints the 16 resource server cases with their spec level. mustbreak as runs MB-09, MB-10 and MB-11 against a deliberately broken local authorization server: all three FAIL, with the requests that got through; against the fixed server all three PASS. mustbreak pdp then fails a local AuthZEN PDP that evaluates incomplete requests and passes one that answers them with 400." src="demo/demo-light.gif" width="800">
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
| OAuth / OIDC authorization server | 18 | PKCE downgrades, inexact `redirect_uri`, a code redeemed twice or by another client, a refresh token replayed or used by another client, hostile Client ID Metadata Documents (private addresses, redirects, 404, oversize, wrong `client_id`), ID-JAGs that are expired, replayed or for another AS, plain-http registration |
| MCP server / resource server | 8 | A request from another web origin (DNS rebinding), headers that contradict the body, a token for another resource, a garbage, altered or expired token, `alg: none` and HS256 key confusion, a token in the query string, token passthrough to an upstream API, a protected field name with a space, other case or a fullwidth character |
| Workload that takes WIMSE credentials | 5 | A WIT without proof of possession, a WPT made for another hop, a WIT that is expired, from another issuer or trust domain, or names a user |
| MCP gateway with an AuthZEN PDP (COAZ-MCP) | 4, not asserted | Calls the PDP cannot tie to one MCP server, a server that claims to be another |
| MCP client, OAuth web client | 11 | Metadata for another resource, authorization server metadata with another `issuer` or without PKCE support, metadata that names another authorization server (does the client secret go there?), a swapped authorization response (login CSRF), a wrong `iss`, a UserInfo `sub` that is not the ID Token's, an ID Token that is expired, for another client or with the wrong nonce |
| AuthZEN PDP | 1 | Requests missing a required attribute, a batch with a broken item |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.svg">
  <img alt="Server cases: mustbreak sends a forbidden request to your authorization server, MCP server or AuthZEN PDP and reads its answer. Client cases: your MCP client or web app connects to mustbreak, which plays a hostile authorization server, resource server or OpenID provider and sends a forbidden answer. pass means the target refused as the spec requires, FAIL means it accepted what the spec forbids, error means the honest attempt that runs first did not work, so a refusal would prove nothing." src="docs/img/how-it-works-light.svg" width="100%">
</picture>

## What it does not check

- Whether an implementation follows the spec in the normal case. Use the OpenID conformance suite for that.
- Scanning for exposed MCP servers or tool-poisoning in tool descriptions.
- Finding problems in production services you do not own. Run it against your own deployment or a local build.

What each case needs from the setup, and what it reports without it: [limits of the cases](docs/cases.md#limits-of-the-cases-as-written).

## Results against real implementations

CI runs the cases against 10 open-source implementations, 13 builds in all, on every push. Each run compares every status with a file in [e2e/expect/](e2e/expect), and the grid below is drawn from those files ([e2e/matrix](e2e/matrix)), so it shows what CI last confirmed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/results-dark.svg">
  <img alt="Grid of e2e results, one row per case and one column per implementation. Authorization servers: Keycloak 26.8.2 and nightly, rauthy 0.38.2, ferriskey 0.12.0, ZITADEL v4.21.0, dex v2.46.1 and master. MCP server: FastMCP 4.2.7 and 4.2.11. Clients: go-sdk v1.9.0 and oauth2-proxy v7.15.6. AuthZEN PDPs: opa-authzen-plugin 0.13.0 and OpenFGA v1.23.0. The full list of statuses is in docs/interop.md." src="docs/img/results-light.svg" width="100%">
</picture>

How each target is set up, every status, and the notes behind each fail: [docs/interop.md](docs/interop.md).

## Bugs found

Reported from mustbreak runs:

| Status | Project | Case | What happened |
| --- | --- | --- | --- |
| **fixed** in 4.2.8 | FastMCP 4.2.7 | MB-04 | A proxy with auth forwards the client's `Authorization` header to its backend ([fastmcp#7088](https://github.com/PrefectHQ/fastmcp/issues/7088), fix [#7156](https://github.com/PrefectHQ/fastmcp/pull/7156)) |
| **fixed** in 0.38.1 | rauthy 0.38.0 | MB-10 | A wrong `code_verifier` gets 401 `Unauthorized` instead of `invalid_grant` ([rauthy#2055](https://github.com/sebadob/rauthy/issues/2055), fix [#2056](https://github.com/sebadob/rauthy/pull/2056)) |
| open | ZITADEL v4.21.0 | MB-10 | Exchanges a code issued without `code_challenge` when a `code_verifier` is sent, a PKCE downgrade ([zitadel#13247](https://github.com/zitadel/zitadel/issues/13247)) |
| open | Keycloak 26.8.2, nightly | MB-22, MB-23 | Shows its login page for Client ID Metadata Documents it must refuse ([keycloak#55829](https://github.com/keycloak/keycloak/issues/55829), [#55830](https://github.com/keycloak/keycloak/issues/55830)) |
| open | Keycloak 26.8.2 | MB-19 | Registers a plain-http `redirect_uri` on a remote host; the client policy that refuses it answers 403 `insufficient_scope` ([keycloak#55831](https://github.com/keycloak/keycloak/issues/55831)) |

The other fails in the grid were known before:

| Case | Target | What happened |
| --- | --- | --- |
| MB-05 | Keycloak 26.8.2 | Fetched a Client ID Metadata Document from a private address. Fixed for 27.0.0 ([keycloak#53812](https://github.com/keycloak/keycloak/issues/53812)); nightly passes |
| MB-09 | Keycloak, ZITADEL, dex | PKCE is not required for public clients by default. Keycloak and dex pass once configured; ZITADEL has no setting ([zitadel#13049](https://github.com/zitadel/zitadel/issues/13049)) |
| MB-34 | FastMCP 4.2.7 | Served a request with a foreign `Origin`. Fixed in [fastmcp#7193](https://github.com/PrefectHQ/fastmcp/pull/7193), released in 4.2.9 |
| MB-41 | Keycloak 26.8.2, nightly | A public client's refresh token can be used again by default. Passes with "Revoke Refresh Token" on |
| MB-22, MB-23 | rauthy, ferriskey | Requirements added in CIMD draft -03 (November 2026), newer than these releases |
| MB-17 | dex v2.46.1 | Used UserInfo claims whose `sub` differs from the ID Token's (dex as an OIDC client). Fixed in [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828) |

Found something with mustbreak? A PR that adds it here is welcome.

## Use

Pick the subcommand by what you are testing:

| You are testing | Command | mustbreak |
| --- | --- | --- |
| An OAuth / OIDC authorization server | `mustbreak as --issuer https://as.example --profile as.yaml` | sends forbidden requests |
| An MCP server or other resource server | `mustbreak rs --resource https://mcp.example/mcp` (`--profile rs.yaml` for the cases that need a token) | sends forbidden requests and tokens |
| A workload that takes WIMSE credentials | `mustbreak rs --profile wimse.yaml --case MB-24,MB-25,MB-26,MB-27,MB-28` | issues the WIT and is the calling workload |
| An MCP gateway that asks an AuthZEN PDP | `mustbreak rs --profile gateway.yaml --case MB-29,MB-30,MB-31,MB-32` | is the client, the PDP and the servers behind it |
| An MCP client | `mustbreak client --run 'my-client connect {url}'` | is the hostile MCP server and AS; runs your client once per attempt |
| A web app that logs in with OAuth / OIDC | `mustbreak client --login-url 'https://app.example/login'` | is the hostile OP and the browser |
| An AuthZEN PDP | `mustbreak pdp --url https://pdp.example` | sends incomplete requests |

`mustbreak list` prints every case with its role and level. Common flags:

```bash
--case MB-05,MB-07     # run only these
--profile dex.yaml     # target-specific setup: test clients, how to get a code or token
--report report.md     # also write a Markdown report: what was sent, what came back, the spec section
--json                 # machine-readable result (schema mustbreak.results/v1)
--fail-on must         # exit 2 if a MUST-level case fails or cannot run, or if none ran (must | should | any)
-v                     # print the evidence for every case
--cacert ca.pem        # trust this CA for the target instead of the system roots
--cert c.pem --key k.pem  # present a client certificate (mutual TLS)
```

Each case reports `pass`, `fail`, `skip` (the target does not support the feature, or the profile does not give what the case needs) or `error` (the case could not run). A case decides from what the target sends back, or from what mustbreak's own listeners receive. Where a pass could come from a broken setup, the case first runs an honest attempt (the right `code_verifier`, a valid token, honest metadata) and reports `error` if that does not work.

### Profile

A profile tells mustbreak how to drive the target: test clients, how to get a code or token, the listener the target fetches from. [docs/profile.md](docs/profile.md) has every key; [e2e/dex-as.yaml](e2e/dex-as.yaml) is a working one for dex.

### GitHub Action

```yaml
- uses: dyokto/mustbreak@v0.3.0
  with:
    version: v0.3.0
    args: as --profile .github/mustbreak.yaml --fail-on must
```

The Markdown report goes to the job summary; `summary: "false"` turns that off.

## Cases

47 cases. Level is the strongest keyword the cited spec text uses. [docs/cases.md](docs/cases.md) has, for every case, the RFC or spec section it enforces, the refusal it expects, and the spec versions the sections were checked against.

- [Authorization server](docs/cases.md#authorization-server-mustbreak-as) (`mustbreak as`), 18 cases: MB-05 to MB-11, MB-14 to MB-16, MB-19, MB-21 to MB-23, MB-38 to MB-41
- [Resource server / MCP server](docs/cases.md#resource-server--mcp-server-mustbreak-rs) (`mustbreak rs`), 17 cases: MB-03, MB-04, MB-18, MB-24 to MB-32, MB-34 to MB-37, MB-44
- [Client](docs/cases.md#client-mustbreak-client) (`mustbreak client`), 11 cases: MB-01, MB-02, MB-12, MB-13, MB-17, MB-33, MB-42, MB-43, MB-45 to MB-47
- [AuthZEN PDP](docs/cases.md#authzen-pdp-mustbreak-pdp) (`mustbreak pdp`), 1 case: MB-20

The WIMSE and COAZ-MCP cases follow drafts:

| Case | Draft section |
| --- | --- |
| MB-24 WIT without proof of possession | draft-ietf-wimse-workload-creds-03 §5.1; draft-ietf-wimse-wpt-02 §2 |
| MB-25 WPT for another hop or target URI | draft-ietf-wimse-wpt-02 §2, §3.1.7; draft-ietf-wimse-workload-creds-03 §5.2 |
| MB-26 WPT replayed at the next hop | draft-ietf-wimse-wpt-02 §2, §3.1.7; draft-ietf-wimse-workload-creds-03 §5.2 |
| MB-27 WIT expired, wrong issuer, wrong trust domain | draft-ietf-wimse-workload-creds-03 §3, §5.1.3, §9.3.1; draft-ietf-wimse-identifier-04 §7.3 |
| MB-28 WIT that names a user | draft-ietf-wimse-workload-creds-03 §5.1.3; draft-ietf-wimse-identifier-04 §4.1, §7.1 |
| MB-29 Decision request without the server (undecided) | COAZ-MCP "Default Mappings" |
| MB-30 Server claims to be another (undecided) | COAZ-MCP "Untrusted Declared-Mapping Attributes"; COAZ Framework "Trust-Anchored Fields" |
| MB-31 `aud` names only the gateway (undecided) | COAZ-MCP "Default Mappings", "Token Integrity" |
| MB-32 Server supplies its own identity (undecided) | COAZ-MCP "Declared Mappings", "PEP Behavior"; COAZ Framework "Trust-Anchored Fields" |

The undecided ones wait on [openid/authzen#830](https://github.com/openid/authzen/issues/830). They run, but report what would be a `pass` or `fail` as `skip`, and never trip `--fail-on`.

Cases taken from fixes that already landed: MB-03 ([modelcontextprotocol/go-sdk#1388](https://github.com/modelcontextprotocol/go-sdk/pull/1388)), MB-12 ([GHSA-7g9f-57qp-jhgx](https://github.com/zalando/skipper/security/advisories/GHSA-7g9f-57qp-jhgx), zalando/skipper), MB-15 ([cloudflare/workers-oauth-provider#303](https://github.com/cloudflare/workers-oauth-provider/pull/303)), MB-17 ([dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828)), MB-33 ([GHSA-vqqp-x5qm-5qp4](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-vqqp-x5qm-5qp4), FastMCP), MB-34 ([PrefectHQ/fastmcp#7193](https://github.com/PrefectHQ/fastmcp/pull/7193)).

## Contributing

A new case is one file in `internal/cases/`, citing the spec section it enforces and the refusal it expects, with a fixture test the case fails when that refusal is turned off. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules and the checks to run; [docs/cases.md](docs/cases.md) is where the case's row goes. A new server for the e2e grid: [docs/interop.md](docs/interop.md#adding-a-server).

## Security

Report a vulnerability in mustbreak itself through [private vulnerability reporting](https://github.com/dyokto/mustbreak/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) also lists what mustbreak sends and where. A bug mustbreak finds in someone else's implementation goes to that project, by its own security policy.

## License

[Apache-2.0](LICENSE)
