"""
AbuseIPDB Feed Client
Queries the AbuseIPDB API for IP address reputation and abuse reports.
Free tier: 1,000 requests/day. Paid tiers available for higher volume.
API docs: https://docs.abuseipdb.com/
"""

import httpx
import os
from typing import Optional
from models import FeedResult

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
BASE_URL = "https://api.abuseipdb.com/api/v2"


async def query_abuseipdb(ip: str) -> FeedResult:
    """
    Query AbuseIPDB for an IP address reputation score and abuse category history.
    Returns confidence score (0-100), total reports, last report date, and abuse categories.
    """
    feed_name = "AbuseIPDB"

    if not ABUSEIPDB_API_KEY:
        return FeedResult(
            feed_name=feed_name,
            found=False,
            error="API key not configured — set ABUSEIPDB_API_KEY in .env",
        )

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{BASE_URL}/check",
                headers={
                    "Key": ABUSEIPDB_API_KEY,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": ip,
                    "maxAgeInDays": 90,
                    "verbose": True,
                },
            )
            response.raise_for_status()
            data = response.json().get("data", {})

        confidence = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        last_reported = data.get("lastReportedAt")

        # Map AbuseIPDB category IDs to human-readable labels
        categories = _map_categories(data.get("reports", []))

        tags = []
        if data.get("isTor"):
            tags.append("tor-exit-node")
        if data.get("isWhitelisted"):
            tags.append("whitelisted")
        if confidence >= 75:
            tags.append("high-confidence-malicious")
        if total_reports >= 100:
            tags.append("heavily-reported")

        return FeedResult(
            feed_name=feed_name,
            found=total_reports > 0,
            abuse_confidence_score=confidence,
            total_reports=total_reports,
            last_seen=last_reported,
            categories=categories,
            tags=tags,
            raw_url=f"https://www.abuseipdb.com/check/{ip}",
        )

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 402:
            return FeedResult(feed_name=feed_name, found=False, error="Rate limit exceeded")
        if e.response.status_code == 422:
            return FeedResult(feed_name=feed_name, found=False, error="Invalid IP address")
        return FeedResult(feed_name=feed_name, found=False, error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return FeedResult(feed_name=feed_name, found=False, error=str(e))


# AbuseIPDB category ID → label mapping
ABUSE_CATEGORIES = {
    1: "DNS Compromise",
    2: "DNS Poisoning",
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VOIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}


def _map_categories(reports: list) -> list[str]:
    """Extract unique category labels from AbuseIPDB report history."""
    seen_cats = set()
    for report in reports:
        for cat_id in report.get("categories", []):
            if cat_id in ABUSE_CATEGORIES:
                seen_cats.add(ABUSE_CATEGORIES[cat_id])
    return sorted(seen_cats)
