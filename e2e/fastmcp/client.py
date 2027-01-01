"""FastMCP's OAuth client for the MB-49 e2e run (e2e/fastmcp.sh).

Connects once and exits. Tokens are kept in a directory, so the next run
starts from them, as a desktop client does after a restart. The browser is
replaced: the authorization URL is followed here.
"""

import argparse
import asyncio
import http.client
import pathlib
import threading
import time
import urllib.parse
import webbrowser

from fastmcp import Client
from fastmcp.client.auth import OAuth
from key_value.aio.stores.filetree import (
    FileTreeStore,
    FileTreeV1KeySanitizationStrategy,
)

p = argparse.ArgumentParser()
p.add_argument("url")
p.add_argument("--store", required=True)
a = p.parse_args()


def location(url: str) -> str | None:
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPConnection(u.netloc, timeout=5)
    c.request("GET", f"{u.path}?{u.query}")
    return c.getresponse().getheader("Location")


def browse(url: str) -> None:
    callback = location(url)
    # The callback server starts after the browser is opened.
    for _ in range(100):
        try:
            location(callback)
            return
        except ConnectionError:
            time.sleep(0.1)


def open_browser(url: str, *_: object) -> bool:
    threading.Thread(target=browse, args=(url,), daemon=True).start()
    return True


webbrowser.open = open_browser


async def main() -> None:
    # FastMCP's keys are URLs.
    keys = FileTreeV1KeySanitizationStrategy(directory=pathlib.Path(a.store))
    store = FileTreeStore(data_directory=a.store, key_sanitization_strategy=keys)
    auth = OAuth(token_storage=store, callback_timeout=15)
    async with Client(a.url, auth=auth) as client:
        await client.list_tools()
    print("connected")


asyncio.run(main())
