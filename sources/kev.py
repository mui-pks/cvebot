import config
from .common import get


def fetch():
    """Yield (cve_id, fields) for every KEV entry."""
    for v in get(config.KEV_URL).json().get("vulnerabilities", []):
        yield v["cveID"], dict(
            kev=True,
            name=v.get("vulnerabilityName"),
            kev_added=v.get("dateAdded"),
            product=f"{v.get('vendorProject', '')} {v.get('product', '')}".strip(),
            summary=v.get("shortDescription"),
            remediation=[v["requiredAction"]] if v.get("requiredAction") else None,
        )
