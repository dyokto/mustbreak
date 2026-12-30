# /// script
# requires-python = ">=3.11"
# dependencies = ["fastmcp==4.2.7"]
# ///
"""FastMCP resource servers for the rs e2e run (e2e/fastmcp.sh).

Both serve /mcp behind FastMCP's own JWTVerifier, configured with the token
AS's JWKS, issuer and the server's resource URL as the audience.

  verifier  a server with one tool, so MB-03 and MB-18 test JWTVerifier.
  proxy     the same server as a FastMCP proxy to an upstream MCP server,
            with FastMCP's default settings, so MB-04 tests what the proxy
            sends upstream.
"""

import argparse

from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import JWTVerifier

p = argparse.ArgumentParser()
p.add_argument("kind", choices=["verifier", "proxy"])
p.add_argument("--port", type=int, required=True)
p.add_argument("--issuer", required=True)
p.add_argument("--upstream", help="the upstream MCP server (proxy)")
a = p.parse_args()

resource = f"http://127.0.0.1:{a.port}/mcp"
auth = JWTVerifier(jwks_uri=a.issuer + "/jwks", issuer=a.issuer, audience=resource)

if a.kind == "verifier":
    mcp = FastMCP("mustbreak-e2e", auth=auth)

    @mcp.tool
    def echo(text: str) -> str:
        return text

else:
    from fastmcp.server import create_proxy

    mcp = create_proxy(a.upstream, name="mustbreak-e2e-proxy", auth=auth)

# No host: MB-48 tests where FastMCP listens by default.
mcp.run(transport="http", port=a.port, path="/mcp")
