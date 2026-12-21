<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/mustbreak.png" width="96" alt="mustbreak">

# mustbreak

[![CI](https://github.com/dyokto/mustbreak/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/mustbreak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dyokto/mustbreak)](https://github.com/dyokto/mustbreak/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Send what the spec forbids. Check that it is refused.**

Negative tests for OAuth, MCP authorization, ID-JAG and AuthZEN implementations. Each of the 23 cases sends the request an attacker would send (a PKCE downgrade, a token minted for another resource, a Client ID Metadata Document URL on a private address) and checks that the target refuses it the way the cited RFC or spec section says it must.

Found with it so far: a PKCE downgrade in ZITADEL, FastMCP's auth proxy passing the client's token to its backend (fixed), rauthy answering a wrong `code_verifier` with a non-standard error (fixed in 0.38.1), and Keycloak accepting what it must refuse in client registration. [The list](#bugs-found).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="mustbreak list prints all 23 cases with their role and spec level. mustbreak as runs MB-09, MB-10 and MB-11 against a deliberately broken local authorization server: all three FAIL, with the requests that got through; against the fixed server all three PASS. mustbreak pdp then fails a local AuthZEN PDP that evaluates incomplete requests and passes one that answers them with 400." src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> mustbreak is before 1.0: flags, the profile format and the `--json` output may change between minor releases.

## Try it

On loopback, against the AuthZEN PDP from the test fixtures, started so that it evaluates requests it must refuse:

```bash
go install github.com/dyokto/mustbreak@latest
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

## Install

```bash
brew install kanywst/tap/mustbreak
```

```bash
go install github.com/dyokto/mustbreak@latest
```

Prebuilt binaries for macOS and Linux are on the [releases page](https://github.com/dyokto/mustbreak/releases), with SBOMs, cosign signatures and build provenance. To check v0.1.3, download `mustbreak-0.1.3-checksums.txt`, its `.sigstore.json` bundle and your archive, then:

```bash
cosign verify-blob \
  --bundle mustbreak-0.1.3-checksums.txt.sigstore.json \
  --certificate-identity https://github.com/dyokto/mustbreak/.github/workflows/release.yml@refs/tags/v0.1.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  mustbreak-0.1.3-checksums.txt
sha256sum --ignore-missing -c mustbreak-0.1.3-checksums.txt
gh attestation verify mustbreak-0.1.3-linux-amd64.tar.gz -R dyokto/mustbreak
```

Docs site: <https://dyokto.github.io/mustbreak/>.

mustbreak moved from `kanywst/mustbreak` to `dyokto/mustbreak` on 2026-12-03. Releases up to v0.1.1 use the module path `github.com/kanywst/mustbreak` and verify with `-R kanywst/mustbreak`.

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

A profile tells mustbreak how to drive the target: test clients, how to get a code or token, the listener the target fetches from. [docs/profile.md](docs/profile.md) has every key; [e2e/dex-as.yaml](e2e/dex-as.yaml) is a working one for dex.

### GitHub Action

```yaml
- uses: dyokto/mustbreak@v0.1.3
  with:
    version: v0.1.3
    args: as --profile .github/mustbreak.yaml --fail-on must
```

## Cases

23 cases. Level is the strongest keyword the cited spec text uses. [docs/cases.md](docs/cases.md) has, for every case, the RFC or spec section it enforces, the refusal it expects, and the spec versions the sections were checked against.

- [Authorization server](docs/cases.md#authorization-server-mustbreak-as) (`mustbreak as`), 14 cases: MB-05 to MB-11, MB-14 to MB-16, MB-19, MB-21 to MB-23
- [Resource server / MCP server](docs/cases.md#resource-server--mcp-server-mustbreak-rs) (`mustbreak rs`), 3 cases: MB-03, MB-04, MB-18
- [Client](docs/cases.md#client-mustbreak-client) (`mustbreak client`), 5 cases: MB-01, MB-02, MB-12, MB-13, MB-17
- [AuthZEN PDP](docs/cases.md#authzen-pdp-mustbreak-pdp) (`mustbreak pdp`), 1 case: MB-20

Cases taken from fixes that already landed: MB-03 ([modelcontextprotocol/go-sdk#1388](https://github.com/modelcontextprotocol/go-sdk/pull/1388)), MB-12 ([GHSA-7g9f-57qp-jhgx](https://github.com/zalando/skipper/security/advisories/GHSA-7g9f-57qp-jhgx), zalando/skipper), MB-15 ([cloudflare/workers-oauth-provider#303](https://github.com/cloudflare/workers-oauth-provider/pull/303)), MB-17 ([dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828)).

## Contributing

A new case is one file in `internal/cases/`, citing the spec section it enforces and the refusal it expects, with a fixture test the case fails when that refusal is turned off. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules and the checks to run; [docs/cases.md](docs/cases.md) is where the case's row goes. A new server for the e2e grid: [docs/interop.md](docs/interop.md#adding-a-server).

## Security

Report a vulnerability in mustbreak itself through [private vulnerability reporting](https://github.com/dyokto/mustbreak/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) also lists what mustbreak sends and where. A bug mustbreak finds in someone else's implementation goes to that project, by its own security policy.

## License

[Apache-2.0](LICENSE)
