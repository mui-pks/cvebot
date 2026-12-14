"""Free social sources, all best-effort. Same entry shape as rss.fetch.

- Mastodon: public tag RSS (infosec.exchange). No account needed.
- Bluesky: search now requires login. Set BSKY_HANDLE + BSKY_APP_PASSWORD (free app password) to enable.
- Reddit: public RSS, often rate-limited/blocked; failures are logged and skipped.
"""
import os

import requests

import config
from .common import extract_cves, get
from . import rss as _rss


def _item(source, title, link, text):
    return dict(source=source, title=title, link=link, text=text, cves=extract_cves(text))


def mastodon(tags=("cve", "infosec", "zeroday"), instance="https://infosec.exchange"):
    out = []
    for t in tags:
        out += _rss.fetch("Mastodon", f"{instance}/tags/{t}.rss")
    return out


def reddit(sub):
    return _rss.fetch(f"r/{sub}", f"https://www.reddit.com/r/{sub}/.rss")


def bluesky(query="CVE-"):
    handle, pw = os.getenv("BSKY_HANDLE"), os.getenv("BSKY_APP_PASSWORD")
    if not (handle and pw):
        return []
    s = requests.post("https://bsky.social/xrpc/com.atproto.server.createSession",
                      json={"identifier": handle, "password": pw}, timeout=20)
    s.raise_for_status()
    tok = s.json()["accessJwt"]
    data = get("https://bsky.social/xrpc/app.bsky.feed.searchPosts",
               headers={"Authorization": f"Bearer {tok}"},
               params={"q": query, "limit": 50, "sort": "latest"}).json()
    out = []
    for p in data.get("posts", []):
        text = p.get("record", {}).get("text", "")
        rkey = p["uri"].rsplit("/", 1)[-1]
        out.append(_item("Bluesky", text[:80],
                         f"https://bsky.app/profile/{p['author']['handle']}/post/{rkey}", text))
    return out
