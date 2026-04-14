"""
AlienVault OTX (Open Threat Exchange) Feed Client
Queries the OTX API for threat intelligence pulses, malware families,
threat actor attribution, and geolocation data.
Free API key available at: https://otx.alienvault.com/
API docs: https://otx.alienvault.com/api
"""

import httpx
import os
from typing import Optional
from models import FeedResult, IOCType, GeoLocation

OTX_API_KEY = os.getenv("OTX_API_KEY", "")
BASE_URL = "https://otx.alienvault.com/api/v1"


async def query_otx(ioc: str, ioc_type: IOCType) -> tuple[FeedResult, Optional[GeoLocation]]:
    """
    Query AlienVault OTX for threat intelligence pulses associated with an IOC.
    Also returns geolocation data for IP addresses.
    Returns (FeedResult, GeoLocation | None).
    """
    feed_name = "AlienVault OTX"

    if not OTX_API_KEY:
        return FeedResult(
            feed_name=feed_name,
            found=False,
            error="API key not configured — set OTX_API_KEY in .env (free at otx.alienvault.com)",
        ), None

    endpoint, geo_endpoint = _build_endpoints(ioc, ioc_type)
    if not endpoint:
        return FeedResult(feed_name=feed_name, found=False, error="Unsupported IOC type"), None

    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    geo = None

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            # General query
            response = await client.get(endpoint, headers=headers)
            if response.status_code == 404:
                return FeedResult(feed_name=feed_name, found=False), None
            response.raise_for_status()
            data = response.json()

            # Geolocation query for IPs
            if geo_endpoint:
                geo_resp = await client.get(geo_endpoint, headers=headers)
                if geo_resp.status_code == 200:
                    geo = _parse_geo(geo_resp.json())

        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses = data.get("pulse_info", {}).get("pulses", [])

        malware_families = _extract_malware_families(pulses)
        threat_actors = _extract_threat_actors(pulses)
        tags = _extract_tags(pulses)
        first_seen, last_seen = _extract_dates(pulses)

        return FeedResult(
            feed_name=feed_name,
            found=pulse_count > 0,
            total_reports=pulse_count,
            malware_families=malware_families,
            threat_actors=threat_actors,
            tags=tags,
            first_seen=first_seen,
            last_seen=last_seen,
            raw_url=f"https://otx.alienvault.com/indicator/{_get_otx_type(ioc_type)}/{ioc}",
        ), geo

    except httpx.HTTPStatusError as e:
        return FeedResult(feed_name=feed_name, found=False, error=f"HTTP {e.response.status_code}"), None
    except Exception as e:
        return FeedResult(feed_name=feed_name, found=False, error=str(e)), None


def _build_endpoints(ioc: str, ioc_type: IOCType) -> tuple[Optional[str], Optional[str]]:
    if ioc_type == IOCType.ip:
        return (
            f"{BASE_URL}/indicators/IPv4/{ioc}/general",
            f"{BASE_URL}/indicators/IPv4/{ioc}/geo",
        )
    elif ioc_type == IOCType.domain:
        return f"{BASE_URL}/indicators/domain/{ioc}/general", None
    elif ioc_type == IOCType.hash:
        return f"{BASE_URL}/indicators/file/{ioc}/general", None
    elif ioc_type == IOCType.url:
        return f"{BASE_URL}/indicators/url/{ioc}/general", None
    return None, None


def _get_otx_type(ioc_type: IOCType) -> str:
    return {
        IOCType.ip: "IPv4",
        IOCType.domain: "domain",
        IOCType.hash: "file",
        IOCType.url: "url",
    }.get(ioc_type, "IPv4")


def _parse_geo(data: dict) -> GeoLocation:
    return GeoLocation(
        country=data.get("country_name"),
        country_code=data.get("country_code"),
        city=data.get("city"),
        latitude=data.get("latitude"),
        longitude=data.get("longitude"),
        asn=data.get("asn"),
        org=data.get("organization"),
    )


def _extract_malware_families(pulses: list) -> list[str]:
    families = set()
    for pulse in pulses:
        for tag in pulse.get("tags", []):
            if any(kw in tag.lower() for kw in ["trojan", "rat", "banker", "stealer", "ransomware", "botnet"]):
                families.add(tag)
        malware = pulse.get("malware_families", [])
        if isinstance(malware, list):
            for m in malware:
                if isinstance(m, dict):
                    families.add(m.get("display_name", ""))
                elif isinstance(m, str):
                    families.add(m)
    return [f for f in sorted(families) if f][:8]


def _extract_threat_actors(pulses: list) -> list[str]:
    actors = set()
    for pulse in pulses:
        for actor in pulse.get("adversary", []) if isinstance(pulse.get("adversary"), list) else [pulse.get("adversary", "")]:
            if actor:
                actors.add(actor)
    return sorted(actors)


def _extract_tags(pulses: list) -> list[str]:
    tags = set()
    for pulse in pulses[:10]:  # Limit to recent 10 pulses for tag extraction
        for tag in pulse.get("tags", []):
            tags.add(tag.lower())
    return sorted(tags)[:15]


def _extract_dates(pulses: list) -> tuple[Optional[str], Optional[str]]:
    dates = [p.get("created") for p in pulses if p.get("created")]
    if not dates:
        return None, None
    dates.sort()
    return dates[0], dates[-1]
