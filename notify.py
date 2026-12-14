import html
import logging

import requests

import config

log = logging.getLogger("notify")
LEVEL_ICON = {1: "⚠️", 2: "🔶", 3: "🚨"}


def format_cve(cve_id, rec, level, reasons, sources):
    e = lambda x: html.escape(str(x), quote=False)
    icon = LEVEL_ICON.get(level, '⚠️')
    title = rec.get("name") or (rec.get("summary") or "").split(". ")[0][:120]
    lines = [f"{icon} <b>{e(title)}</b>" if title else f"{icon} <b>{e(cve_id)}</b>"]
    head = [e(cve_id)]
    if rec.get("cvss"):
        head.append(f"CVSS {rec['cvss']}")
    if rec.get("kev"):
        head.append("Exploited in the wild (CISA KEV) ✅")
    if rec.get("epss") is not None:
        head.append(f"Exploit likelihood (EPSS) {rec['epss']:.0%}")
    lines.append(" | ".join(head))
    if rec.get("product"):
        lines.append(f"<b>Product:</b> {e(rec['product'])}")
    if rec.get("summary"):
        lines.append(f"<b>Summary:</b> {e(rec['summary'][:500])}")
    lines.append(f"<b>Why:</b> {e('; '.join(reasons))}")
    if rec.get("poc"):
        pocs = "\n".join(f"• {e(u)}" for u in rec["poc"][:5])
        lines.append(f"<b>PoC (unverified, lab use only):</b>\n{pocs}")
    else:
        lines.append("<b>PoC:</b> none found yet")
    rem = rec.get("remediation") or []
    if rem:
        lines.append("<b>Remediation:</b>\n" + "\n".join(f"• {e(r[:300] + ('…' if len(r) > 300 else ''))}" for r in rem[:5]))
    else:
        lines.append("<b>Remediation:</b> no official fix found yet; check vendor advisory, "
                     "apply mitigations/WAF rules, hunt for IOCs")
    if sources:
        lines.append(f"<b>Seen in:</b> {e(', '.join(sources))}")
    lines.append(f"https://nvd.nist.gov/vuln/detail/{e(cve_id)}")
    return "\n".join(lines)


def send(text, dry_run=False):
    if dry_run or not config.TELEGRAM_TOKEN:
        print("---- ALERT (dry-run) ----\n" + text + "\n")
        return True
    r = requests.post(
        f"https://api.telegram.org/bot{config.TELEGRAM_TOKEN}/sendMessage",
        json={"chat_id": config.TELEGRAM_CHAT_ID, "text": text[:4096], "parse_mode": "HTML",
              "disable_web_page_preview": True},
        timeout=20)
    if not r.ok:
        log.error("telegram error %s %s", r.status_code, r.text[:200])
    return r.ok
