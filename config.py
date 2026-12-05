import logging
import os
from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger(__name__)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID   = os.getenv("TELEGRAM_CHAT_ID", "")

# Scanner behaviour
CONCURRENCY          = 8
PER_HOST_CONCURRENCY = 2      # per-host throttle to survive WAFs
REQUEST_TIMEOUT      = 15
MAX_PARAMS_PER_URL   = 40
MAX_CRAWL_PAGES      = 25
MAX_CRAWL_DEPTH      = int(os.getenv("MAX_CRAWL_DEPTH", "3"))
STORED_SETTLE_SECS   = 3      # wait before re-fetching stored-XSS listing
REQUEST_DELAY        = float(os.getenv("REQUEST_DELAY", "0.1"))  # base per-host delay (s), + up to 0.1s jitter
EXCLUDE_PATHS        = [s.strip() for s in
                       os.getenv("EXCLUDE_PATHS", "logout,signout").split(",") if s.strip()]
PROXY               = os.getenv("PROXY", "")
AUTH_COOKIE         = os.getenv("AUTH_COOKIE", "")
AUTH_HEADER         = os.getenv("AUTH_HEADER", "")
BLIND_CALLBACK_URL  = os.getenv("BLIND_CALLBACK_URL", "")
MAX_DOM_URLS         = int(os.getenv("MAX_DOM_URLS", "10"))
# Round 8: probe scope. Default is stored + DOM only — reflected
# stages (GET params, POST forms, JSON, headers, blind) do not run
# unless "reflected" is listed, e.g. SCAN_TYPES=stored,dom,reflected.
# The reflected code stays in place; this only gates which stages run.
SCAN_TYPES = {s.strip().lower() for s in
              os.getenv("SCAN_TYPES", "stored,dom").split(",") if s.strip()}
# Round 2 features
MAX_BROWSER_CRAWL_PAGES = int(os.getenv("MAX_BROWSER_CRAWL_PAGES", "10"))
MAX_STORED_RENDER_PAGES = int(os.getenv("MAX_STORED_RENDER_PAGES", "15"))
OBFUSCATE_JS         = os.getenv("OBFUSCATE_JS", "true").lower() in ("1", "true", "yes")
COMMUNITY_PAYLOADS   = os.getenv("COMMUNITY_PAYLOADS", "community-payloads.txt")
# Round 6: raised from 10 to 16 so the newer MIME/unicode vectors
# (appended at the end of the file) are actually reached.
MAX_COMMUNITY_PER_PARAM = int(os.getenv("MAX_COMMUNITY_PER_PARAM", "16"))
# Round 4: per-context payload mutations tried per param (after the
# evasion variants, before the obfuscated loaders).
MAX_MUTATIONS_PER_PARAM = int(os.getenv("MAX_MUTATIONS_PER_PARAM", "8"))
# Round 6: browser/confirmation tuning (oMLX suggestions, sane subset).
# BROWSER_TIMEOUT is the per-load timeout in ms; BROWSER_SETTLE_SECS
# is how long confirmation waits for window.__hk to appear.
# BROWSER_ARGS is a space-separated list of extra Chromium flags.
# NOTE: --disable-web-security is deliberately NOT among them — it
# would let payloads execute that a real browser blocks, so
# confirmations would be false.
BROWSER_TIMEOUT = int(os.getenv("BROWSER_TIMEOUT", "30000"))
BROWSER_SETTLE_SECS = float(os.getenv("BROWSER_SETTLE_SECS", "5"))
BROWSER_ARGS = os.getenv(
    "BROWSER_ARGS", "--no-sandbox --disable-dev-shm-usage").split()
USER_AGENT           = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/124.0 Safari/537.36")


def validate():
    """Warn loudly (log + stdout) when Telegram reporting is not configured.

    Does NOT change how the token is used: the bot token is still baked
    into exploit payloads for exfil, per the project owner's decision.
    """
    missing = []
    if not TELEGRAM_BOT_TOKEN:
        missing.append("TELEGRAM_BOT_TOKEN")
    if not TELEGRAM_CHAT_ID:
        missing.append("TELEGRAM_CHAT_ID")
    if missing:
        msg = ("Telegram not configured (missing: %s). Telegram reporting "
               "and payload exfil will not work."
               % ", ".join(missing))
        log.warning(msg)
        print("WARNING: " + msg)
    unknown = SCAN_TYPES - {"stored", "dom", "reflected"}
    if unknown:
        log.warning("SCAN_TYPES has unknown entries: %s "
                    "(known: stored, dom, reflected)",
                    ", ".join(sorted(unknown)))
