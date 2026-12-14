import feedparser

import config
from .common import extract_cves


def fetch(name, url):
    """Return entries as dicts: title, link, text, cves."""
    feed = feedparser.parse(url, agent=config.USER_AGENT)
    out = []
    for e in feed.entries[:50]:
        text = f"{e.get('title', '')} {e.get('summary', '')}"
        out.append(dict(source=name, title=e.get("title", ""), link=e.get("link", ""),
                        text=text, cves=extract_cves(text)))
    return out
