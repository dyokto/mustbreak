# Quick start

Run mustbreak against two local AuthZEN policy decision points built from its own test fixture, one that evaluates a request it must refuse and one that refuses it, then against the MCP client in modelcontextprotocol/go-sdk. It needs Go and runs on loopback; nothing is sent to a service you do not own.

## Install

<!-- tabs -->

### Homebrew

```sh
brew install kanywst/tap/mustbreak
```

### Go

Needs Go 1.26.0 or later (the `go` line in `go.mod`). Installs to `$(go env GOPATH)/bin`.

```sh
go install github.com/dyokto/mustbreak@latest
```

### Linux and macOS binary

Pick the archive for your platform from the [releases page](https://github.com/dyokto/mustbreak/releases): `darwin-arm64`, `darwin-amd64`, `linux-amd64` or `linux-arm64`.

```sh
gh release download -R dyokto/mustbreak -p 'mustbreak-*-linux-amd64.tar.gz'
tar xzf mustbreak-*-linux-amd64.tar.gz mustbreak
sudo install mustbreak /usr/local/bin/
```

### Debian and Ubuntu

```sh
gh release download -R dyokto/mustbreak -p 'mustbreak_*_linux_amd64.deb'
sudo apt install ./mustbreak_*_linux_amd64.deb
```

### Fedora and RHEL

```sh
gh release download -R dyokto/mustbreak -p 'mustbreak_*_linux_amd64.rpm'
sudo dnf install ./mustbreak_*_linux_amd64.rpm
```

### GitHub Action

The action downloads the release archive for the runner, checks it against the release's `checksums.txt`, and runs `mustbreak` with `args`. It runs on Linux and macOS runners.

```yaml
- uses: dyokto/mustbreak@v0.3.0
  with:
    version: v0.3.0
    args: as --profile .github/mustbreak.yaml --fail-on must
```

The Markdown report (`--report`) goes to the job summary; `summary: "false"` turns that off.

<!-- /tabs -->

Check it is on your `PATH`. A release binary prints its version; a `go install ...@latest` build prints the module version, and a build from a clone may print `dev`.

```console
$ mustbreak --version
mustbreak version 0.1.3
```

## Get the targets

The two PDPs come from [e2e/pdp](../e2e/pdp/main.go) and the MCP client from [e2e/gosdk-client](../e2e/gosdk-client/main.go). Neither is part of the mustbreak binary, so build them from a clone:

```sh
git clone --depth 1 https://github.com/dyokto/mustbreak
cd mustbreak
```

## A PDP that fails

AuthZEN Authorization API 1.0 §10.1.1 says a PDP must answer 400 to an evaluation request that is missing a required attribute, such as `subject.type`. With `--fail-open`, the PDP evaluates the request anyway:

<!-- test: run -->
```sh
go build -o bin/mustbreak-pdp ./e2e/pdp
bin/mustbreak-pdp --fail-open --listen 127.0.0.1:8181 &
```

`mustbreak pdp` sends a complete request first, then the same request with each required attribute left out, then a batch with one broken item. `--fail-on must` makes a failed MUST-level case exit 2:

<!-- test: exit=2 -->
```console
$ mustbreak pdp --url http://127.0.0.1:8181 --fail-on must
mustbreak 0.1.3: pdp http://127.0.0.1:8181

FAIL   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
              6 request(s) with a missing attribute were not refused as required
              - evaluation endpoint http://127.0.0.1:8181/access/v1/evaluation
              - control, complete request: HTTP 200 {"decision":true}
              - without subject.type: HTTP 200 {"decision":true}
              - without subject.id: HTTP 200 {"decision":false}
              - without resource.type: HTTP 200 {"decision":true}
              - without resource.id: HTTP 200 {"decision":true}
              - without action.name: HTTP 200 {"decision":false}
              - control batch, two complete items: HTTP 200 {"evaluations":[{"decision":true},{"decision":true}]}
              - batch with an item missing subject.type: HTTP 200 {"evaluations":[{"decision":true},{"decision":true}]}

1 case: 0 pass, 1 fail, 0 skip, 0 error
```

None of the five incomplete requests got 400, three of them were allowed, and the broken batch item got `true`. The control request comes first so that a PDP that refuses everything cannot pass.

## The same PDP, refusing

Start it again without `--fail-open`, on another port:

<!-- test: exit=0 -->
```console
$ bin/mustbreak-pdp --listen 127.0.0.1:8182 &
$ mustbreak pdp --url http://127.0.0.1:8182 --fail-on must -v
mustbreak 0.1.3: pdp http://127.0.0.1:8182

PASS   MB-20  MUST      Evaluation missing a required attribute; a batch where one item errors
              every incomplete request got 400 and the broken batch item was denied
              - evaluation endpoint http://127.0.0.1:8182/access/v1/evaluation
              - control, complete request: HTTP 200 {"decision":true}
              - without subject.type: HTTP 400 missing a required attribute
              - without subject.id: HTTP 400 missing a required attribute
              - without resource.type: HTTP 400 missing a required attribute
              - without resource.id: HTTP 400 missing a required attribute
              - without action.name: HTTP 400 missing a required attribute
              - control batch, two complete items: HTTP 200 {"evaluations":[{"decision":true},{"decision":true}]}
              - batch with an item missing subject.type: HTTP 200 {"evaluations":[{"decision":true},{"context":{"error":{"message":"missing a required attribute","status":400}},"decision":false}]}

1 case: 1 pass, 0 fail, 0 skip, 0 error
```

The exit status is `0`. `-v` prints the evidence for passing cases too; without it, only fails and errors show it.

## An MCP client

For client cases, mustbreak plays a hostile MCP server, authorization server and OpenID provider on `127.0.0.1:8443`, and runs the client once per attempt with `{url}` replaced by the server's URL. The client here is the go-sdk auth example with the browser step replaced, pinned to go-sdk v1.9.0:

```console
$ go build -C e2e/gosdk-client -o ../../bin/gosdk-client .
$ mustbreak client --run 'bin/gosdk-client {url}'
mustbreak 0.1.3: client http://127.0.0.1:8443/mcp

PASS   MB-01  MUST      Protected resource metadata whose resource is not the URL the metadata was derived from
              the client fetched the metadata and did not use it
PASS   MB-02  MUST      resource_metadata in WWW-Authenticate points to metadata for another resource
              the client fetched the metadata and did not use it
SKIP   MB-12  MUST      Attacker's authorization response delivered to the victim's session
              the client sends a PKCE code_challenge, which protects it against a swapped response (RFC 9700 §4.7.1); a forged state proves nothing here, use --login-url for the two-session test
PASS   MB-13  MUST      Authorization response with the wrong iss, or none when iss is advertised
              the client rejected every response with a wrong or missing iss
SKIP   MB-17  MUST      UserInfo sub that differs from the ID Token sub
              the client does not call the UserInfo endpoint
SKIP   MB-33  MUST NOT  Pre-registered client secret, and metadata that names another authorization server
              needs a client with pre-registered credentials: pass {client_id}, {client_secret} and {issuer} in the --run command
PASS   MB-42  MUST      Authorization server metadata without code_challenge_methods_supported
              the client fetched the metadata and went no further
PASS   MB-43  MUST NOT  Authorization server metadata that claims another issuer
              the client fetched the metadata and did not use it
SKIP   MB-45  MUST      ID Token from another issuer or for another client
              an ID Token that is not a JWT changed nothing: the client does not read the ID Token, or a refused login looks like a good one from outside
SKIP   MB-46  MUST      Expired ID Token
              an ID Token that is not a JWT changed nothing: the client does not read the ID Token, or a refused login looks like a good one from outside
SKIP   MB-47  MUST      ID Token with the wrong nonce, or none
              an ID Token that is not a JWT changed nothing: the client does not read the ID Token, or a refused login looks like a good one from outside
SKIP   MB-49  MUST      Stored refresh token, and metadata that names another authorization server
              the client logged in again instead of using its refresh token; it has to keep its tokens from one connection to the next

12 cases: 5 pass, 0 fail, 7 skip, 0 error
```

A `skip` is not a pass: the client lacks the feature the case attacks, or the setup cannot exercise it. Stop the two PDPs with `kill %1 %2` when you are done.

## Your own MCP server

Three cases need nothing but the URL of a server that takes requests without a token: a request from another web origin (MB-34), headers that contradict the body (MB-35), and, for a server on loopback, a request through another network interface (MB-48).

```sh
mustbreak rs --resource http://127.0.0.1:8000/mcp --report report.md
```

The cases that need an access token report `skip` until a profile gives them one. With `--fail-on`, a run where every case at that level was skipped exits 2, because nothing was tested.

`--report` writes a Markdown file with the spec section, the requests and the answers behind each fail and error. Read it before you send it to a maintainer: it quotes what the target answered.

## Your own target

Pick the subcommand by the target's role (`as`, `rs`, `client`, `pdp`) and give mustbreak a profile with the test clients and tokens the selected cases need. [e2e/dex-as.yaml](../e2e/dex-as.yaml) is a working profile for dex. Run it only against your own deployment or a local build.

## Verify a release

Each release has a `checksums.txt` signed keylessly with cosign, an SPDX SBOM per archive, and SLSA build provenance for the archives and packages. Releases up to v0.1.1 were built as `kanywst/mustbreak`: use that name in the identity and `-R` for them.

<!-- test: skip -->
```console
$ cosign verify-blob \
    --bundle mustbreak-0.1.3-checksums.txt.sigstore.json \
    --certificate-identity-regexp '^https://github.com/dyokto/mustbreak/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    mustbreak-0.1.3-checksums.txt
Verified OK
$ sha256sum --ignore-missing -c mustbreak-0.1.3-checksums.txt
mustbreak-0.1.3-linux-amd64.tar.gz: OK
$ gh attestation verify mustbreak-0.1.3-linux-amd64.tar.gz -R dyokto/mustbreak
```

## Next

- [Overview](../README.md): the subcommands, and what mustbreak does not check
- [Cases](cases.md): every case with its spec section, level and expected refusal
- [Profile](profile.md): every key a profile can set
- [Security policy](../SECURITY.md): what mustbreak sends and where
- [Contributing](../CONTRIBUTING.md): how a case and its fixture test are written
