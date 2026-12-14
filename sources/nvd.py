import datetime as dt

import config
from .common import get

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse(item):
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if c.get("metrics", {}).get(key):
            cvss = c["metrics"][key][0]["cvssData"]["baseScore"]
            break
    rem = [r["url"] for r in c.get("references", [])
           if {"Patch", "Vendor Advisory", "Mitigation"} & set(r.get("tags", []))]
    return c["id"], dict(summary=desc, cvss=cvss, remediation=rem, published=c.get("published", "")[:10])


def fetch_recent(since_iso):
    """CVEs modified since `since_iso` (UTC ISO string). Returns list of (id, fields)."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    out, start = [], 0
    while True:
        data = get(NVD, headers=headers, params={
            "lastModStartDate": since_iso, "lastModEndDate": now,
            "startIndex": start, "resultsPerPage": 200}).json()
        out += [parse(i) for i in data.get("vulnerabilities", [])]
        start += data.get("resultsPerPage", 200)
        if start >= data.get("totalResults", 0):
            return out, now


def fetch_one(cve_id):
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    items = get(NVD, headers=headers, params={"cveId": cve_id}).json().get("vulnerabilities", [])
    return parse(items[0]) if items else (cve_id, {})
