"""Reports operational status and configuration for each threat intel feed."""
import os
from models import FeedStatus


async def get_feed_stats() -> list[FeedStatus]:
    return [
        FeedStatus(
            name="AbuseIPDB",
            status="OPERATIONAL" if os.getenv("ABUSEIPDB_API_KEY") else "UNCONFIGURED",
            api_key_configured=bool(os.getenv("ABUSEIPDB_API_KEY")),
            ioc_types_supported=["ip"],
            description="Community-driven IP abuse database. Excellent for C2 IPs, BEC sender IPs, and fraud infrastructure.",
        ),
        FeedStatus(
            name="VirusTotal",
            status="OPERATIONAL" if os.getenv("VIRUSTOTAL_API_KEY") else "UNCONFIGURED",
            api_key_configured=bool(os.getenv("VIRUSTOTAL_API_KEY")),
            ioc_types_supported=["ip", "domain", "hash", "url"],
            description="Multi-vendor antivirus and threat intel aggregator. Best for file hashes, malware families, and vendor detection rates.",
        ),
        FeedStatus(
            name="AlienVault OTX",
            status="OPERATIONAL" if os.getenv("OTX_API_KEY") else "UNCONFIGURED",
            api_key_configured=bool(os.getenv("OTX_API_KEY")),
            ioc_types_supported=["ip", "domain", "hash", "url"],
            description="Open community threat exchange with geolocation, pulse attribution, and threat actor tagging. Free API key available.",
        ),
    ]
