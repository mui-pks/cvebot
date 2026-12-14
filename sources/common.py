import re
import requests
import config

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def extract_cves(text):
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def get(url, **kw):
    headers = kw.pop("headers", {})
    headers.setdefault("User-Agent", config.USER_AGENT)
    r = requests.get(url, headers=headers, timeout=30, **kw)
    r.raise_for_status()
    return r
