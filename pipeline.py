"""Glue: enrich a CVE, score it, alert only on escalation."""
import logging

import config
import notify
import score
from sources import epss, github_poc, nvd

log = logging.getLogger("pipeline")


def enrich(store, cve_id, deep=True):
    """Fill gaps (NVD detail, EPSS, PoC) for a CVE worth looking at."""
    rec = store.get_cve(cve_id)
    try:
        if "cvss" not in rec and "summary" not in rec:
            _, f = nvd.fetch_one(cve_id)
            rec = store.merge_cve(cve_id, **f)
        if deep:
            e = epss.fetch([cve_id]).get(cve_id)
            pocs = github_poc.find_pocs(cve_id)
            rec = store.merge_cve(cve_id, epss=e, poc=pocs)
    except Exception as ex:  # one flaky API must not kill the alert
        log.warning("enrich %s failed: %s", cve_id, ex)
    return rec


def _on_watchlist(rec):
    text = f"{rec.get('product', '')} {rec.get('summary', '')}".lower()
    return any(w in text for w in config.WATCHLIST)


SEED_MODE = False  # first run: record alert state without sending, so history isn't replayed


def evaluate_and_alert(store, cve_id, dry_run=False, force=False):
    rec = store.get_cve(cve_id)
    sources = store.mention_sources(cve_id)
    level, reasons = score.evaluate(rec, sources)
    if level == 0:
        return False
    if level == 1 and not _on_watchlist(rec):
        return False  # CVSS alone is noisy; only alert if it hits your watchlist
    # signature = level + whether PoC/KEV state changed, so new PoC after first alert re-alerts
    sig = level * 10 + (1 if rec.get("poc") else 0) + (2 if rec.get("kev") else 0)
    if not force and sig <= store.alert_level(cve_id):
        return False
    if SEED_MODE:
        store.set_alert_level(cve_id, sig)
        return False
    if notify.send(notify.format_cve(cve_id, rec, level, reasons, sources), dry_run):
        store.set_alert_level(cve_id, sig)
        return True
    return False
