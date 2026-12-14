# cvebot
Polls CISA KEV, NVD, EPSS, GitHub PoCs, security news RSS, Mastodon/Bluesky/Reddit and sends
Telegram alerts (CVE, CVSS/KEV/EPSS, PoC links, remediation) for major vulnerabilities.

## Setup
1. Telegram: message @BotFather -> /newbot -> copy token. Message your bot once, then open
   `https://api.telegram.org/bot<TOKEN>/getUpdates` to read your `chat.id`.
2. `cp .env.example .env` and fill in values (NVD + GitHub tokens strongly recommended).
3. `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
4. `.venv/bin/python main.py --test-message` then `.venv/bin/python main.py --once --dry-run`
5. Run: `.venv/bin/python main.py` (loop) or deploy via `cvebot.service` / GitHub Actions workflow.

The first run seeds KEV silently so you are not flooded with historic entries.
PoC links are never fetched or executed. Treat them as unverified and use a lab only.
# cvebot
# cvebot
