"""Priority scoring. Level 0 = no alert; higher = more urgent. Re-alert only on escalation."""
import datetime as dt

import config


def age_days(rec):
    """Days since the newest-known 'became relevant' date (KEV add or NVD publish); None if unknown."""
    dates = []
    for k in ("kev_added", "published"):
        try:
            dates.append(dt.date.fromisoformat((rec.get(k) or "")[:10]))
        except ValueError:
            pass
    return (dt.date.today() - max(dates)).days if dates else None


def evaluate(rec, buzz_sources):
    """Return (level, reasons) for a merged CVE record."""
    reasons, level = [], 0
    age = age_days(rec)
    if age is not None and age > config.MAX_AGE_DAYS:
        return 0, ["too old"]
    if rec.get("kev"):
        level = max(level, 3)
        reasons.append("CISA KEV (actively exploited)")
    cvss = rec.get("cvss") or 0
    pocs = rec.get("poc") or []
    if pocs and cvss >= config.MIN_CVSS:
        level = max(level, 3)
        reasons.append(f"public PoC + CVSS {cvss}")
    elif pocs and (rec.get("epss") or 0) >= config.EPSS_THRESHOLD:
        level = max(level, 2)
        reasons.append("public PoC + high EPSS")
    if (rec.get("epss") or 0) >= config.EPSS_THRESHOLD:
        level = max(level, 2)
        reasons.append(f"EPSS {rec['epss']:.2f}")
    if cvss >= config.MIN_CVSS:
        level = max(level, 1)
        reasons.append(f"critical CVSS {cvss}")
    if len(buzz_sources) >= config.BUZZ_SOURCES:
        level = max(level, 2)
        reasons.append(f"mentioned by {len(buzz_sources)} sources")
    return level, reasons
