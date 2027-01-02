# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp==2.4.1", "pyjwt[crypto]"]
# ///
"""The MCP Python SDK as a resource server for the e2e run (e2e/python-sdk.sh).

One tool behind the SDK's bearer auth, set up as its authorization guide says:
the verifier checks the JWT and reports its aud, and validate_token_resource
has the SDK compare that with the server's URL.
"""

import argparse
import asyncio

import jwt
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

p = argparse.ArgumentParser()
p.add_argument("--port", type=int, required=True)
p.add_argument("--issuer", required=True)
a = p.parse_args()

resource = f"http://127.0.0.1:{a.port}/mcp"
jwks = jwt.PyJWKClient(a.issuer + "/jwks")


def verify(token: str) -> AccessToken | None:
    try:
        key = jwks.get_signing_key_from_jwt(token)
        # The SDK compares aud, so only its presence is checked here.
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=a.issuer,
            options={"require": ["exp", "aud"], "verify_aud": False},
        )
    except jwt.PyJWTError:
        return None
    aud = claims["aud"]
    aud = [aud] if isinstance(aud, str) else aud
    return AccessToken(
        token=token,
        client_id=str(claims.get("client_id") or claims.get("sub") or "unknown"),
        scopes=[],
        expires_at=claims["exp"],
        resource=resource if resource in aud else aud[0],
    )


class JWTVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        return await asyncio.to_thread(verify, token)


mcp = MCPServer(
    "mustbreak-e2e",
    token_verifier=JWTVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(a.issuer),
        resource_server_url=AnyHttpUrl(resource),
        validate_token_resource=True,
    ),
)


@mcp.tool()
def echo(text: str) -> str:
    return text


# No host: MB-48 tests where the SDK listens by default.
mcp.run(transport="streamable-http", port=a.port)
