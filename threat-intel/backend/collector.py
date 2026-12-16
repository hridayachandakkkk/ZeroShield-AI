"""Fetch public threat intelligence feeds and persist normalized records."""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import feedparser
import requests

from db import mark_collection_complete, save_threats

LOGGER = logging.getLogger("threat_intel.collector")
USER_AGENT = "ZeroShieldAI-ThreatIntel/1.0 (+https://zeroshield.ai)"
REQUEST_TIMEOUT = 30
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
RSS_FEEDS = (
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
)


def _published_iso(value: Any) -> str | None:
    """Convert supported source timestamps to UTC ISO-8601."""
    if not value:
        return None
    if isinstance(value, time.struct_time):
        parsed = datetime(*value[:6], tzinfo=timezone.utc)
    elif isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            try:
                parsed = parsedate_to_datetime(str(value))
            except (TypeError, ValueError, OverflowError):
                return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _safe_url(value: Any) -> str:
    """Return only absolute HTTP(S) links from external feeds."""
    if not isinstance(value, str):
        return ""
    candidate = value.strip()
    parsed = urlparse(candidate)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
    ):
        return ""
    return candidate


def _request_headers() -> dict[str, str]:
    return {"User-Agent": USER_AGENT, "Accept": "application/json, application/rss+xml, application/xml, text/xml"}


def collect_cisa_kev() -> int:
    """Collect and save the 30 newest CISA Known Exploited Vulnerabilities."""
    response = requests.get(
        CISA_KEV_URL,
        headers=_request_headers(),
        timeout=REQUEST_TIMEOUT,
    )
    response.raise_for_status()
    payload = response.json()
    vulnerabilities = payload.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        raise ValueError("CISA KEV response has an invalid vulnerabilities list")

    recent = sorted(
        (item for item in vulnerabilities if isinstance(item, dict)),
        key=lambda item: str(item.get("dateAdded") or ""),
        reverse=True,
    )[:30]
    threats: list[dict[str, Any]] = []
    for item in recent:
        cve_id = str(item.get("cveID") or "").strip()
        if not cve_id:
            continue
        title = str(
            item.get("vulnerabilityName")
            or item.get("shortDescription")
            or cve_id
        ).strip()
        if cve_id not in title:
            title = f"{cve_id}: {title}"
        tags = (
            "ransomware"
            if str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
            else ""
        )
        threats.append(
            {
                "source": "CISA KEV",
                "type": "vulnerability",
                "title": title,
                "severity": "critical",
                "published": _published_iso(item.get("dateAdded")),
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "tags": tags,
            }
        )
    return save_threats(threats)


def _collect_rss_feed(source: str, feed_url: str) -> int:
    """Collect up to 10 recent items from one RSS feed."""
    headers = {**_request_headers(), "Accept": "application/rss+xml, application/xml, text/xml"}
    threats: list[dict[str, Any]] = []
    response = requests.get(feed_url, headers=headers, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    parsed_feed = feedparser.parse(response.content)
    if getattr(parsed_feed, "bozo", False) and not parsed_feed.entries:
        raise ValueError(f"{source} returned an invalid RSS feed")

    entries = sorted(
        parsed_feed.entries,
        key=lambda entry: _published_iso(
            entry.get("published_parsed") or entry.get("updated_parsed")
        ) or "",
        reverse=True,
    )[:10]
    for entry in entries:
        title = str(entry.get("title") or "").strip()
        url = _safe_url(entry.get("link"))
        if not title or not url:
            continue
        threats.append(
            {
                "source": source,
                "type": "news",
                "title": title,
                "severity": "info",
                "published": _published_iso(
                    entry.get("published_parsed")
                    or entry.get("published")
                    or entry.get("updated_parsed")
                    or entry.get("updated")
                ),
                "url": url,
                "tags": "",
            }
        )
    return save_threats(threats)


def collect_hacker_news() -> int:
    """Collect recent security news from The Hacker News."""
    return _collect_rss_feed(*RSS_FEEDS[0])


def collect_bleeping_computer() -> int:
    """Collect recent security news from BleepingComputer."""
    return _collect_rss_feed(*RSS_FEEDS[1])


def collect_threatfox_iocs() -> int:
    """Collect recent ThreatFox IOCs when the abuse.ch API key is configured."""
    api_key = os.getenv("ABUSECH_KEY", "").strip()
    if not api_key:
        LOGGER.info("Skipping ThreatFox collection: ABUSECH_KEY is not configured")
        return 0

    response = requests.post(
        THREATFOX_URL,
        headers={
            **_request_headers(),
            "Auth-Key": api_key,
            "Content-Type": "application/json",
        },
        json={"query": "get_iocs", "days": 1},
        timeout=REQUEST_TIMEOUT,
    )
    response.raise_for_status()
    payload = response.json()
    if payload.get("query_status") not in {"ok", "no_result"}:
        raise ValueError(
            f"ThreatFox returned query status {payload.get('query_status')!r}"
        )
    records = payload.get("data") or []
    if not isinstance(records, list):
        raise ValueError("ThreatFox response has an invalid data list")

    threats: list[dict[str, Any]] = []
    for item in records:
        if not isinstance(item, dict):
            continue
        ioc = str(item.get("ioc") or "").strip()
        if not ioc:
            continue
        confidence = item.get("confidence_level")
        try:
            confidence_value = int(confidence)
        except (TypeError, ValueError):
            confidence_value = 0
        severity = (
            "high" if confidence_value >= 75
            else "medium" if confidence_value >= 40
            else "low"
        )
        raw_tags = item.get("tags") or []
        if isinstance(raw_tags, str):
            tags = raw_tags
        elif isinstance(raw_tags, list):
            tags = ",".join(
                str(tag).strip() for tag in raw_tags if str(tag).strip()
            )
        else:
            tags = ""
        threats.append(
            {
                "source": "abuse.ch ThreatFox",
                "type": "ioc",
                "title": f"{item.get('ioc_type') or 'IOC'}: {ioc}",
                "severity": severity,
                "published": _published_iso(
                    item.get("first_seen_utc") or item.get("first_seen")
                ),
                "url": _safe_url(item.get("reference")),
                "tags": tags,
            }
        )
    return save_threats(threats)


def run_collection_cycle() -> dict[str, int | str]:
    """Run each source independently so a feed failure does not block others."""
    collectors = (
        ("cisa_kev", collect_cisa_kev),
        ("the_hacker_news", collect_hacker_news),
        ("bleeping_computer", collect_bleeping_computer),
        ("threatfox_iocs", collect_threatfox_iocs),
    )
    results: dict[str, int | str] = {}
    for name, collector in collectors:
        try:
            results[name] = collector()
            LOGGER.info("Collected %s new records from %s", results[name], name)
        except Exception:
            LOGGER.exception("Threat intelligence collection failed for %s", name)
            results[name] = "error"
    results["last_updated"] = mark_collection_complete()
    return results
