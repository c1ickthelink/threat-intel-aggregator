"""
VirusTotal Feed Client
Queries VirusTotal v3 API for IP, domain, URL, and file hash analysis.
Free tier: 4 requests/min, 500/day. Premium tiers for higher volume.
API docs: https://developers.virustotal.com/reference/overview
"""

import httpx
import os
from typing import Optional
from models import FeedResult, IOCType

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
BASE_URL = "https://www.virustotal.com/api/v3"


async def query_virustotal(ioc: str, ioc_type: IOCType) -> FeedResult:
    """
    Query VirusTotal for reputation data on IPs, domains, URLs, or file hashes.
    Returns vendor votes, malware families, tags, and threat classifications.
    """
    feed_name = "VirusTotal"

    if not VIRUSTOTAL_API_KEY:
        return FeedResult(
            feed_name=feed_name,
            found=False,
            error="API key not configured — set VIRUSTOTAL_API_KEY in .env",
        )

    endpoint = _build_endpoint(ioc, ioc_type)
    if not endpoint:
        return FeedResult(feed_name=feed_name, found=False, error="Unsupported IOC type for VirusTotal")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                endpoint,
                headers={
                    "x-apikey": VIRUSTOTAL_API_KEY,
                    "Accept": "application/json",
                },
            )

            if response.status_code == 404:
                return FeedResult(feed_name=feed_name, found=False)

            response.raise_for_status()
            data = response.json().get("data", {})
            attrs = data.get("attributes", {})

        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        harmless = stats.get("harmless", 0)
        suspicious = stats.get("suspicious", 0)
        total = malicious + harmless + suspicious + stats.get("undetected", 0)

        # Calculate confidence score
        confidence = int((malicious / max(total, 1)) * 100) if total > 0 else 0

        # Extract malware families and threat actors from analysis results
        malware_families = _extract_malware_families(attrs.get("last_analysis_results", {}))
        threat_actors = _extract_threat_actors(attrs)

        tags = list(attrs.get("tags", []))
        categories = _extract_categories(attrs)

        last_seen = None
        if attrs.get("last_modification_date"):
            import datetime
            last_seen = datetime.datetime.utcfromtimestamp(
                attrs["last_modification_date"]
            ).strftime("%Y-%m-%dT%H:%M:%SZ")

        return FeedResult(
            feed_name=feed_name,
            found=malicious > 0 or suspicious > 0,
            confidence_score=confidence,
            malicious_votes=malicious,
            harmless_votes=harmless,
            last_seen=last_seen,
            malware_families=malware_families,
            threat_actors=threat_actors,
            tags=tags,
            categories=categories,
            raw_url=f"https://www.virustotal.com/gui/{_get_gui_path(ioc_type)}/{ioc}",
        )

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 429:
            return FeedResult(feed_name=feed_name, found=False, error="Rate limit exceeded — VirusTotal free tier: 4 req/min")
        return FeedResult(feed_name=feed_name, found=False, error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return FeedResult(feed_name=feed_name, found=False, error=str(e))


def _build_endpoint(ioc: str, ioc_type: IOCType) -> Optional[str]:
    if ioc_type == IOCType.ip:
        return f"{BASE_URL}/ip_addresses/{ioc}"
    elif ioc_type == IOCType.domain:
        return f"{BASE_URL}/domains/{ioc}"
    elif ioc_type == IOCType.hash:
        return f"{BASE_URL}/files/{ioc}"
    elif ioc_type == IOCType.url:
        import base64
        url_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        return f"{BASE_URL}/urls/{url_id}"
    return None


def _get_gui_path(ioc_type: IOCType) -> str:
    return {
        IOCType.ip: "ip-address",
        IOCType.domain: "domain",
        IOCType.hash: "file",
        IOCType.url: "url",
    }.get(ioc_type, "search")


def _extract_malware_families(analysis_results: dict) -> list[str]:
    """Extract unique malware family names from vendor analysis results."""
    families = set()
    for vendor, result in analysis_results.items():
        category = result.get("category", "")
        result_name = result.get("result", "") or ""
        if category in ("malicious", "suspicious") and result_name:
            # Parse common malware naming conventions
            parts = result_name.replace(".", "/").replace(":", "/").split("/")
            for part in parts:
                cleaned = part.strip()
                if len(cleaned) > 3 and not cleaned.isdigit():
                    families.add(cleaned)
    # Return top 8 most-reported
    return sorted(families)[:8]


def _extract_threat_actors(attrs: dict) -> list[str]:
    """Extract threat actor names from VirusTotal crowdsourced intel."""
    actors = set()
    for item in attrs.get("crowdsourced_ids", []):
        if item.get("rule_name", "").startswith("APT"):
            actors.add(item["rule_name"])
    return sorted(actors)


def _extract_categories(attrs: dict) -> list[str]:
    """Extract human-readable category labels from VirusTotal category map."""
    cats = set()
    for source, cat in attrs.get("categories", {}).items():
        if cat:
            cats.add(cat)
    return sorted(cats)[:6]
