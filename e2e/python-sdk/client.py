"""The MCP Python SDK's OAuth client for the e2e run (e2e/python-sdk.sh).

Connects once and exits. With --store, tokens are kept in that directory, so
the next run starts from them. With --client-id it uses that pre-registered
client, bound to --issuer, instead of dynamic registration. The browser is
replaced: the authorization URL is followed here.
"""

import argparse
import asyncio
import urllib.request

from mcp import Client
from mcp.client.oauth import (
    BrowserAuth,
    FileOAuthStore,
    RegisteredClient,
    ServerSettings,
)

p = argparse.ArgumentParser()
p.add_argument("url")
p.add_argument("--store")
p.add_argument("--client-id")
p.add_argument("--client-secret")
p.add_argument("--issuer")
a = p.parse_args()


def browse(url: str) -> None:
    with urllib.request.urlopen(url, timeout=10) as r:
        r.read()


async def main() -> None:
    tasks: set[asyncio.Task[None]] = set()

    async def open_url(url: str) -> None:
        # The SDK waits for the redirect after this returns.
        tasks.add(asyncio.create_task(asyncio.to_thread(browse, url)))

    options = {}
    if a.store:
        options["store"] = FileOAuthStore(a.store, encryption_key=None)
    if a.client_id:
        client = RegisteredClient(issuer=a.issuer, client_id=a.client_id, client_secret=a.client_secret)
        options["server_settings"] = {a.url: ServerSettings(client=client)}
    auth = BrowserAuth("mustbreak e2e", open_url=open_url, **options)
    async with Client(a.url, auth=auth) as c:
        await c.list_tools()
    print("connected")


asyncio.run(main())
