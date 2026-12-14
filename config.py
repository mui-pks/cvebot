import os
from dotenv import load_dotenv

load_dotenv()

TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
WATCHLIST = [w.strip().lower() for w in os.getenv("WATCHLIST", "").split(",") if w.strip()]
MIN_CVSS = float(os.getenv("MIN_CVSS", "9.0"))
EPSS_THRESHOLD = float(os.getenv("EPSS_THRESHOLD", "0.5"))
BUZZ_SOURCES = int(os.getenv("BUZZ_SOURCES", "3"))
MAX_AGE_DAYS = int(os.getenv("MAX_AGE_DAYS", "30"))
DB_PATH = os.getenv("DB_PATH", "cvebot.db")
USER_AGENT = "cvebot/0.1 (incident-response alerting)"

NEWS_FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "TheHackerNews": "https://feeds.feedburner.com/TheHackersNews",
    "SecurityWeek": "https://feeds.feedburner.com/securityweek",
    "Krebs": "https://krebsonsecurity.com/feed/",
    "ProjectZero": "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "MSRC": "https://msrc.microsoft.com/blog/feed",
    "ExploitDB": "https://www.exploit-db.com/rss.xml",
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
