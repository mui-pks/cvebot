from .common import get


def fetch(cve_ids):
    """Return {cve_id: epss_float} for up to 100 ids per call."""
    out = {}
    ids = list(cve_ids)
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        data = get("https://api.first.org/data/v1/epss", params={"cve": ",".join(chunk)}).json()
        for row in data.get("data", []):
            out[row["cve"]] = float(row["epss"])
    return out
