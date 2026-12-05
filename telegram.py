import html
import logging

import httpx
from config import TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID

log = logging.getLogger(__name__)

API = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"


def esc(value) -> str:
    """Escape a value for Telegram parse_mode=HTML.

    Use on every interpolated value (target, type, context, param,
    header, fields, url, evasion) before building a message, so that
    `<`, `>` and `&` inside payload URLs no longer break parsing.
    """
    return html.escape(str(value), quote=True)


async def send(text: str, parse_mode: str = "HTML"):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            resp = await c.post(f"{API}/sendMessage", json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": text[:4000],
                "parse_mode": parse_mode,
                "disable_web_page_preview": True,
            })
            resp.raise_for_status()
    except Exception:
        log.warning("telegram send failed", exc_info=True)
