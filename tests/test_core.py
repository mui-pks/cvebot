import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config, score, notify
from sources.common import extract_cves
from sources.nvd import parse
from store import Store


def test_cve_regex():
    assert extract_cves("see cve-2025-1234 and CVE-2024-12345, CVE-2025-1234") == [
        "CVE-2024-12345", "CVE-2025-1234"]


def test_scoring():
    assert score.evaluate({"kev": True}, [])[0] == 3
    assert score.evaluate({"cvss": 9.8}, [])[0] == 1
    assert score.evaluate({"cvss": 9.8, "poc": ["x"]}, [])[0] == 3
    assert score.evaluate({"cvss": 5}, ["a", "b", "c"])[0] == 2
    assert score.evaluate({"cvss": 5}, [])[0] == 0


def test_store_merge_and_alert_state(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    s.merge_cve("CVE-2025-1", poc=["a"])
    rec = s.merge_cve("CVE-2025-1", poc=["b"], cvss=9.1)
    assert rec["poc"] == ["a", "b"] and rec["cvss"] == 9.1
    assert s.alert_level("CVE-2025-1") == 0
    s.set_alert_level("CVE-2025-1", 31)
    assert s.alert_level("CVE-2025-1") == 31


def test_nvd_parse():
    item = {"cve": {"id": "CVE-2025-9", "descriptions": [{"lang": "en", "value": "bad"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
            "references": [{"url": "http://fix", "tags": ["Patch"]}, {"url": "http://x", "tags": []}]}}
    assert parse(item) == ("CVE-2025-9", {"summary": "bad", "cvss": 9.8, "remediation": ["http://fix"], "published": ""})


def test_format_escapes_html():
    out = notify.format_cve("CVE-2025-1", {"summary": "<script>", "kev": True}, 3, ["KEV"], [])
    assert "&lt;script&gt;" in out and "CISA KEV" in out


def test_old_cves_ignored():
    import datetime as dt
    old = (dt.date.today() - dt.timedelta(days=400)).isoformat()
    new = (dt.date.today() - dt.timedelta(days=2)).isoformat()
    assert score.evaluate({"kev": True, "kev_added": old}, [])[0] == 0
    assert score.evaluate({"kev": True, "kev_added": new}, [])[0] == 3


def test_title_uses_attack_name():
    out = notify.format_cve("CVE-2025-1", {"name": "IIS Path Equivalence Vulnerability", "kev": True,
                                           "epss": 0.55}, 3, ["KEV"], [])
    assert out.splitlines()[0].endswith("<b>IIS Path Equivalence Vulnerability</b>")
    assert "EPSS) 55%" in out
