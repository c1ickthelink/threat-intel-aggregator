"""
IOC Aggregator — Orchestrates concurrent queries to all threat intel feeds
and merges results into a unified IOCResult response.
"""

import asyncio
import re
from typing import Optional

from models import IOCResult, IOCType, GeoLocation, FeedResult
from feeds.abuseipdb import query_abuseipdb
from feeds.virustotal import query_virustotal
from feeds.otx import query_otx


def detect_ioc_type(ioc: str) -> IOCType:
    """Auto-detect IOC type from format."""
    # IPv4
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ipv4_pattern, ioc):
        return IOCType.ip

    # MD5, SHA1, SHA256 hash
    if re.match(r"^[a-f0-9]{32}$", ioc):  # MD5
        return IOCType.hash
    if re.match(r"^[a-f0-9]{40}$", ioc):  # SHA1
        return IOCType.hash
    if re.match(r"^[a-f0-9]{64}$", ioc):  # SHA256
        return IOCType.hash

    # URL
    if ioc.startswith(("http://", "https://")):
        return IOCType.url

    # Default to domain
    return IOCType.domain


async def aggregate_ioc(ioc: str, ioc_type: Optional[IOCType]) -> dict:
    """
    Concurrently query all configured threat intel feeds for a given IOC.
    Merges results into a unified response with deduped malware families,
    threat actors, tags, and an aggregate confidence score.
    """
    if not ioc_type:
        ioc_type = detect_ioc_type(ioc)

    # Build task list based on IOC type
    tasks = []
    task_names = []

    # AbuseIPDB — IPs only
    if ioc_type == IOCType.ip:
        tasks.append(query_abuseipdb(ioc))
        task_names.append("abuseipdb")

    # VirusTotal — IPs, domains, hashes, URLs
    tasks.append(query_virustotal(ioc, ioc_type))
    task_names.append("virustotal")

    # AlienVault OTX — all types
    tasks.append(query_otx(ioc, ioc_type))
    task_names.append("otx")

    # Execute all queries concurrently
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)

    feeds: list[FeedResult] = []
    geo: Optional[GeoLocation] = None

    for name, result in zip(task_names, raw_results):
        if isinstance(result, Exception):
            feeds.append(FeedResult(feed_name=name, found=False, error=str(result)))
            continue

        # OTX returns a tuple (FeedResult, GeoLocation | None)
        if name == "otx":
            feed_result, geo_result = result
            feeds.append(feed_result)
            if geo_result and not geo:
                geo = geo_result
        else:
            feeds.append(result)

    # Merge and deduplicate across all feeds
    all_malware = list({f for feed in feeds for f in feed.malware_families})
    all_actors = list({a for feed in feeds for a in feed.threat_actors})
    all_tags = list({t for feed in feeds for t in feed.tags})

    # Date range
    all_first = [f.first_seen for f in feeds if getattr(f, "first_seen", None)]
    all_last = [f.last_seen for f in feeds if f.last_seen]
    first_seen = min(all_first) if all_first else None
    last_seen = max(all_last) if all_last else None

    # Aggregate score — weighted average of feed scores
    aggregate_score = _compute_aggregate_score(feeds, ioc_type)
    verdict = _compute_verdict(aggregate_score)

    hits = sum(1 for f in feeds if f.found and not f.error)

    return IOCResult(
        ioc=ioc,
        ioc_type=ioc_type,
        geo=geo,
        feeds=feeds,
        aggregate_score=aggregate_score,
        verdict=verdict,
        threat_actors=sorted(all_actors),
        malware_families=sorted(all_malware),
        tags=sorted(all_tags)[:20],
        first_seen=first_seen,
        last_seen=last_seen,
        sources_queried=len(feeds),
        sources_with_hits=hits,
    ).model_dump()


def _compute_aggregate_score(feeds: list[FeedResult], ioc_type: IOCType) -> int:
    """
    Compute a weighted aggregate maliciousness score (0-100) from all feed results.
    Weights: VirusTotal 40%, AbuseIPDB 35% (IPs), OTX pulse count 25%.
    """
    scores = []

    for feed in feeds:
        if feed.error or not feed.found:
            continue

        if feed.feed_name == "VirusTotal" and feed.confidence_score is not None:
            scores.append(("vt", feed.confidence_score, 0.40))
        elif feed.feed_name == "AbuseIPDB" and feed.abuse_confidence_score is not None:
            scores.append(("abuse", feed.abuse_confidence_score, 0.35))
        elif feed.feed_name == "AlienVault OTX" and feed.total_reports is not None:
            # Normalize pulse count to 0-100 (cap at 50 pulses = 100 score)
            normalized = min(feed.total_reports * 2, 100)
            scores.append(("otx", normalized, 0.25))

    if not scores:
        return 0

    total_weight = sum(w for _, _, w in scores)
    weighted_sum = sum(score * weight for _, score, weight in scores)
    return int(weighted_sum / total_weight)


def _compute_verdict(score: int) -> str:
    if score >= 70:
        return "MALICIOUS"
    elif score >= 40:
        return "SUSPICIOUS"
    elif score >= 10:
        return "LOW RISK"
    return "CLEAN"
