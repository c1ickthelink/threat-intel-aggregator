from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from enum import Enum


class IOCType(str, Enum):
    ip = "ip"
    domain = "domain"
    hash = "hash"
    url = "url"


class GeoLocation(BaseModel):
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    is_vpn: Optional[bool] = None
    is_tor: Optional[bool] = None
    is_datacenter: Optional[bool] = None


class FeedResult(BaseModel):
    feed_name: str
    found: bool
    confidence_score: Optional[int] = None       # 0-100
    malicious_votes: Optional[int] = None
    harmless_votes: Optional[int] = None
    abuse_confidence_score: Optional[int] = None
    total_reports: Optional[int] = None
    last_seen: Optional[str] = None
    tags: List[str] = []
    malware_families: List[str] = []
    threat_actors: List[str] = []
    categories: List[str] = []
    raw_url: Optional[str] = None                # Link to source report
    error: Optional[str] = None


class PaymentRiskScore(BaseModel):
    score: int                                   # 0-100
    level: str                                   # LOW | MEDIUM | HIGH | CRITICAL
    payment_rails_at_risk: List[str] = []        # ACH, Wire, SWIFT, RTP, etc.
    fraud_typologies: List[str] = []             # BEC, Account Takeover, etc.
    compliance_flags: List[str] = []             # GLBA, PCI-DSS, etc.
    rationale: List[str] = []                    # Bullet-point reasons


class IOCResult(BaseModel):
    ioc: str
    ioc_type: IOCType
    geo: Optional[GeoLocation] = None
    feeds: List[FeedResult] = []
    aggregate_score: int = 0                     # 0-100 overall maliciousness
    verdict: str = "UNKNOWN"                     # CLEAN | SUSPICIOUS | MALICIOUS | UNKNOWN
    threat_actors: List[str] = []
    malware_families: List[str] = []
    tags: List[str] = []
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    payment_risk: Optional[PaymentRiskScore] = None
    query_time_ms: Optional[int] = None
    from_cache: bool = False
    sources_queried: int = 0
    sources_with_hits: int = 0


class FeedStatus(BaseModel):
    name: str
    status: str                                  # OPERATIONAL | DEGRADED | DOWN | UNCONFIGURED
    api_key_configured: bool
    rate_limit_remaining: Optional[int] = None
    rate_limit_reset: Optional[str] = None
    last_successful_query: Optional[str] = None
    ioc_types_supported: List[str] = []
    description: str
