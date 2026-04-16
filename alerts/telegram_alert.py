#!/usr/bin/env python3

import json
import logging
import os
import time
import threading
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)


def _make_retry_session(
    retries: int = 3,
    backoff_factor: float = 1.5,
    status_forcelist: tuple = (429, 500, 502, 503, 504),
) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        read=retries,
        connect=retries,
        backoff_factor=backoff_factor,
        status_forcelist=status_forcelist,
        allowed_methods=["POST"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


class _TokenBucket:
    def __init__(self, capacity: int = 18, refill_period: float = 60.0) -> None:
        self._capacity = capacity
        self._tokens = float(capacity)
        self._refill_rate = capacity / refill_period
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
            time.sleep(0.25)
        return False

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._capacity, self._tokens + elapsed * self._refill_rate)
        self._last_refill = now


_SEVERITY_EMOJI = {"high": "🔴", "medium": "🟡", "low": "🟢"}


def _format_message(alert: dict) -> str:
    severity = alert.get("severity", "unknown").upper()
    rule = alert.get("rule", "unknown")
    source_ip = alert.get("source_ip", "unknown")
    description = alert.get("description", "—")
    events = alert.get("events", [])
    alert_id = alert.get("alert_id", "—")
    emoji = _SEVERITY_EMOJI.get(severity.lower(), "⚪")

    lines = [
        "🚨 *SOC ALERT*",
        "",
        f"*Rule:* `{rule}`",
        f"*Severity:* {emoji} `{severity}`",
        f"*Source IP:* `{source_ip}`",
        f"*Description:* {description}",
        "",
        f"*Events:* {len(events)}",
        f"*Alert ID:* `{alert_id}`",
    ]

    if events:
        sample_str = json.dumps(events[0], indent=2, ensure_ascii=False)
        if len(sample_str) > 800:
            sample_str = sample_str[:800] + "\n... [truncated]"
        lines += ["", "*First event:*", "```json", sample_str, "```"]

    return "\n".join(lines)


class _TelegramTransport:
    API_URL = "https://api.telegram.org/bot{token}/sendMessage"

    def __init__(self, bot_token: str, chat_id: str) -> None:
        self._url = self.API_URL.format(token=bot_token)
        self._chat_id = chat_id
        self._session = _make_retry_session()
        self._limiter = _TokenBucket()

    def send(self, text: str) -> bool:
        if not self._limiter.acquire(timeout=10.0):
            logger.warning("Telegram rate-limiter timeout")
            return False

        payload = {
            "chat_id": self._chat_id,
            "text": text,
            "parse_mode": "Markdown",
            "disable_web_page_preview": True,
        }

        try:
            resp = self._session.post(self._url, json=payload, timeout=15)

            if resp.status_code == 429:
                retry_after = resp.json().get("parameters", {}).get("retry_after", 5)
                time.sleep(int(retry_after))
                return False

            if not resp.ok:
                logger.error("Telegram API %s: %s", resp.status_code, resp.text[:200])
                return False

            return True

        except requests.RequestException as exc:
            logger.error("Telegram transport error: %s", exc)
            return False


class _WebhookTransport:
    def __init__(self, webhook_url: str) -> None:
        self._url = webhook_url
        self._session = _make_retry_session()

    def send(self, text: str) -> bool:
        try:
            resp = self._session.post(self._url, json={"text": text}, timeout=15)
            if not resp.ok:
                logger.error("Webhook %s: %s", resp.status_code, resp.text[:200])
                return False
            return True
        except requests.RequestException as exc:
            logger.error("Webhook error: %s", exc)
            return False


class TelegramAlert:
    def __init__(
        self,
        bot_token: str | None = None,
        chat_id: str | None = None,
        webhook_url: str | None = None,
    ) -> None:
        token = bot_token or os.getenv("TELEGRAM_BOT_TOKEN", "")
        cid = chat_id or os.getenv("TELEGRAM_CHAT_ID", "")
        wh = webhook_url or os.getenv("ALERT_WEBHOOK_URL", "")

        self._transports: list[Any] = []

        if token and cid:
            self._transports.append(_TelegramTransport(token, cid))

        if wh:
            self._transports.append(_WebhookTransport(wh))

        if not self._transports:
            logger.warning("TelegramAlert: no transport configured.")

    def send_alert(self, alert: dict) -> bool:
        try:
            if not isinstance(alert, dict):
                return False

            message = _format_message(alert)

            for transport in self._transports:
                try:
                    if transport.send(message):
                        logger.info(
                            "Alert sent [%s] rule=%s ip=%s via %s",
                            alert.get("alert_id", "?"),
                            alert.get("rule", "?"),
                            alert.get("source_ip", "?"),
                            type(transport).__name__,
                        )
                        return True
                except Exception as exc:
                    logger.error("%s failed: %s", type(transport).__name__, exc)

            return False

        except Exception as exc:
            logger.error("send_alert error: %s", exc)
            return False

    def send_bulk(self, alerts: list[dict]) -> dict[str, bool]:
        return {
            alert.get("alert_id", "unknown"): self.send_alert(alert)
            for alert in alerts
        }