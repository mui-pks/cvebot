"""cvebot entrypoint.

  python main.py --once [--dry-run]   one polling pass (use with cron / GitHub Actions)
  python main.py [--dry-run]          long-running scheduler (VPS / systemd)
"""
import argparse
import datetime as dt
import logging

import config
import notify
import pipeline
import pipeline as _p
from sources import epss, kev, rss, social
from store import Store

log = logging.getLogger("cvebot")


def safe(fn):
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except Exception as ex:
            log.warning("%s failed: %s", fn.__name__, ex)
    wrapper.__name__ = fn.__name__
    return wrapper


@safe
def job_kev(store, dry):
    first_run = store.kv_get("kev_seeded") is None
    for cve_id, fields in kev.fetch():
        known = store.get_cve(cve_id).get("kev")
        store.merge_cve(cve_id, **fields)
        if first_run or known:
            continue  # seed silently on first run so you aren't flooded with history
        pipeline.enrich(store, cve_id)
        pipeline.evaluate_and_alert(store, cve_id, dry)
    store.kv_set("kev_seeded", "1")


@safe
def job_nvd(store, dry):
    from sources import nvd
    since = store.kv_get("nvd_since") or (
        dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
    items, now = nvd.fetch_recent(since)
    for cve_id, fields in items:
        rec = store.merge_cve(cve_id, **fields)
        if (rec.get("cvss") or 0) >= config.MIN_CVSS:
            pipeline.enrich(store, cve_id)
            pipeline.evaluate_and_alert(store, cve_id, dry)
    store.kv_set("nvd_since", now)


def handle_entries(store, entries, dry):
    for e in entries:
        for cve_id in e["cves"]:
            store.add_mention(cve_id, e["source"], e["link"])
            pipeline.enrich(store, cve_id)
            pipeline.evaluate_and_alert(store, cve_id, dry)
        if not e["cves"]:
            watch_story(store, e, dry)


def watch_story(store, e, dry):
    """Zero-day / no-CVE-yet stories: watchlist product + exploitation keywords."""
    t = e["text"].lower()
    hot = any(k in t for k in ("zero-day", "0-day", "actively exploited", "web shell", "webshell",
                               "in the wild", "rce", "remote code execution", "exploit"))
    if hot and any(w in t for w in config.WATCHLIST) and store.alert_level("story:" + e["link"]) == 0:
        msg = (f"📰 <b>Developing story</b> (no CVE yet)\n{e['title']}\n"
               f"Source: {e['source']}\n{e['link']}")
        if notify.send(msg, dry):
            store.set_alert_level("story:" + e["link"], 1)


@safe
def job_news(store, dry):
    for name, url in config.NEWS_FEEDS.items():
        try:
            handle_entries(store, rss.fetch(name, url), dry)
        except Exception as ex:
            log.warning("feed %s failed: %s", name, ex)


@safe
def job_social(store, dry):
    for fn in (social.mastodon, social.bluesky, lambda: social.reddit("netsec"),
               lambda: social.reddit("cybersecurity")):
        try:
            handle_entries(store, fn(), dry)
        except Exception as ex:
            log.warning("social source failed: %s", ex)


@safe
def job_epss(store, dry):
    ids = [r[0] for r in store.db.execute("SELECT id FROM cve").fetchall()][:500]
    for cve_id, score_ in epss.fetch(ids).items():
        store.merge_cve(cve_id, epss=score_)
        pipeline.evaluate_and_alert(store, cve_id, dry)


def send_recent(store, days, dry, limit=10):
    """On-demand: alert on KEV entries added in the last `days` days (newest first), ignoring dedupe."""
    import datetime as _dt
    cutoff = (_dt.date.today() - _dt.timedelta(days=days)).isoformat()
    recent = sorted(((f["kev_added"], c, f) for c, f in kev.fetch()
                     if (f.get("kev_added") or "") >= cutoff), reverse=True)[:limit]
    notify.send(f"📋 cvebot: {len(recent)} KEV additions in the last {days} days (newest first)", dry)
    for _, cve_id, fields in recent:
        store.merge_cve(cve_id, **fields)
        pipeline.enrich(store, cve_id)
        pipeline.evaluate_and_alert(store, cve_id, dry, force=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--test-message", action="store_true")
    ap.add_argument("--recent", type=int, metavar="DAYS", help="send recent KEV additions now")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    if args.test_message:
        print("sent" if notify.send("✅ cvebot test message", args.dry_run) else "failed")
        return
    store = Store()
    if args.recent:
        _p.SEED_MODE = False
        send_recent(store, args.recent, args.dry_run)
        return
    _p.SEED_MODE = store.kv_get("seeded") is None
    if _p.SEED_MODE:
        log.info("first run: seeding silently, no alerts will be sent")
    jobs = [(job_kev, 15), (job_nvd, 30), (job_news, 15), (job_social, 15), (job_epss, 360)]
    if args.once:
        for fn, _ in jobs:
            fn(store, args.dry_run)
        store.kv_set("seeded", "1")
        return
    for fn, _ in jobs:  # loop mode: do the silent seeding pass first
        fn(store, args.dry_run)
    store.kv_set("seeded", "1")
    _p.SEED_MODE = False
    from apscheduler.schedulers.blocking import BlockingScheduler
    sched = BlockingScheduler()
    for fn, minutes in jobs:
        sched.add_job(fn, "interval", minutes=minutes, args=[store, args.dry_run],
                      next_run_time=dt.datetime.now(), max_instances=1, coalesce=True)
    sched.start()


if __name__ == "__main__":
    main()
