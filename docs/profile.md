# Profile

A profile tells mustbreak how to drive the target. Only what the selected cases need has to be there. [e2e/dex-as.yaml](../e2e/dex-as.yaml) is a working one for dex; [e2e/](../e2e) has the rest.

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
  tokens: { valid: "...", other_resource: "...", expired: "..." }   # or fetched with client_credentials and `resource`, except `expired` (MB-36)
  upstream: { tool: fetch, arguments: { url: "https://mb.example/upstream" } }
  protected:                       # an item the caller may read but not write (MB-44)
    name: _layout                  # the server refuses to write this one
    allowed: note                  # and writes this one
    write: { tool: update_post, arguments: { id: 1, meta: { "{name}": "{value}" } } }
    read: { tool: get_post_meta, arguments: { id: 1, key: "{name}" } }   # returns that item only
  gateway:                         # an MCP gateway in front of mustbreak's two servers (MB-29 to MB-32)
    a: { id: "https://a.example/mcp", prefix: a_ }   # the identifier and tool name prefix the gateway uses
    b: { id: "https://b.example/mcp", prefix: b_ }   # or `url`, when each server has its own URL

wimse:                             # a workload that takes a WIT and a WPT (MB-24 to MB-28)
  url: https://orders.example/v1/orders      # requested with GET; defaults to `resource`
  workload: wimse://example.com/mustbreak    # the caller's Workload Identifier
  key: wit.pem                     # signs the WIT; without it, a generated key served at {public_url}/jwks
  next_hop: { url: https://stock.example/v1/items }   # a second workload that trusts the same key (MB-26)

client:
  run: "my-client connect {url} --id {client_id} --secret {client_secret} --issuer {issuer}"   # the last three only for a client with pre-registered credentials (MB-33)
  rfc9207: true                    # a web client that implements RFC 9207 (MB-13)
  downstream: { token_url: https://dex.example/token, id: app, secret: "...", redirect_uri: https://app.example/cb }   # for a client that is itself an AS (MB-17)

pdp: { url: https://pdp.example, subject: { type: user, id: alice }, resource: { type: doc, id: "1" }, action: { name: read } }
```

For `rs.gateway`, configure the gateway with the PDP at `{public_url}/coaz/pdp` and the MCP servers at `{public_url}/coaz/a/mcp` and `{public_url}/coaz/b/mcp`.

What some cases need beyond the profile, and what they report without it: [limits of the cases](cases.md#limits-of-the-cases-as-written).
