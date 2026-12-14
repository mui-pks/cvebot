import time

import config
from .common import get


def find_pocs(cve_id):
    """Links to GitHub repos named/described after the CVE. Never cloned or executed."""
    headers = {"Accept": "application/vnd.github+json"}
    if config.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {config.GITHUB_TOKEN}"
    time.sleep(2.2 if config.GITHUB_TOKEN else 6.5)  # search API: 30/min authed, 10/min anon
    data = get("https://api.github.com/search/repositories", headers=headers,
               params={"q": f"{cve_id} in:name,description", "sort": "updated", "per_page": 5}).json()
    return [i["html_url"] for i in data.get("items", [])]
