"""
Payment Threat Intelligence Aggregator — Backend API
Aggregates IOC data from AbuseIPDB, VirusTotal, and AlienVault OTX,
enriches with geolocation and payment fraud context for financial institutions.
"""

from dotenv import load_dotenv
load_dotenv()

import asyncio
import time
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional
import logging

from feeds.aggregator import aggregate_ioc
from feeds.feed_stats import get_feed_stats
from enrichment.payment_context import score_payment_risk
from models import IOCType, IOCResult, FeedStatus
from cache import get_cached, set_cached

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Payment Threat Intel Aggregator",
    description="Multi-feed IOC enrichment platform for payment fraud threat intelligence",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    return {"status": "operational", "service": "Payment Threat Intel Aggregator"}


@app.get("/api/enrich", response_model=IOCResult)
async def enrich_ioc(
    ioc: str = Query(..., description="IP address, domain, or file hash to enrich"),
    ioc_type: Optional[IOCType] = Query(None, description="Type hint: ip | domain | hash"),
    force_refresh: bool = Query(False, description="Bypass cache and re-query all feeds"),
):
    """
    Enrich a single IOC against all configured threat intelligence feeds.
    Returns aggregated context including geolocation, threat actor attribution,
    malware families, and payment fraud relevance scoring.
    """
    ioc = ioc.strip().lower()

    # Check cache first
    cache_key = f"ioc:{ioc}"
    if not force_refresh:
        cached = get_cached(cache_key)
        if cached:
            logger.info(f"Cache hit for IOC: {ioc}")
            cached["from_cache"] = True
            return cached

    logger.info(f"Enriching IOC: {ioc}")
    start_time = time.time()

    try:
        result = await aggregate_ioc(ioc, ioc_type)
        result["payment_risk"] = score_payment_risk(result)
        result["query_time_ms"] = int((time.time() - start_time) * 1000)
        result["from_cache"] = False

        # Cache for 1 hour
        set_cached(cache_key, result, ttl=3600)
        return result

    except Exception as e:
        logger.error(f"Enrichment failed for {ioc}: {e}")
        raise HTTPException(status_code=500, detail=f"Enrichment failed: {str(e)}")


@app.get("/api/feeds/status", response_model=list[FeedStatus])
async def feed_status():
    """Returns operational status and rate limit info for all configured feeds."""
    return await get_feed_stats()


@app.get("/api/bulk-enrich")
async def bulk_enrich(
    iocs: str = Query(..., description="Comma-separated list of IOCs (max 10)"),
):
    """
    Enrich multiple IOCs concurrently. Limited to 10 per request to respect
    upstream API rate limits.
    """
    ioc_list = [i.strip() for i in iocs.split(",") if i.strip()][:10]

    if not ioc_list:
        raise HTTPException(status_code=400, detail="No valid IOCs provided")

    tasks = [aggregate_ioc(ioc, None) for ioc in ioc_list]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    enriched = []
    for ioc, result in zip(ioc_list, results):
        if isinstance(result, Exception):
            enriched.append({"ioc": ioc, "error": str(result)})
        else:
            result["payment_risk"] = score_payment_risk(result)
            enriched.append(result)

    return {"results": enriched, "count": len(enriched)}


@app.get("/api/recent-iocs")
async def recent_iocs():
    """
    Returns a curated set of high-priority payment fraud IOCs from
    recent public threat reports (CISA, FS-ISAC, FBI advisories).
    Useful as a starting point for payment fraud threat hunting.
    """
    from enrichment.payment_context import PAYMENT_FRAUD_IOC_WATCHLIST
    return {"iocs": PAYMENT_FRAUD_IOC_WATCHLIST}
