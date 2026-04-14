"""
Payment Fraud Context Enrichment
This is the Bottomline-specific layer — it takes a raw IOC result and scores it
for relevance to payment fraud, BEC, insider threats, and SWIFT attacks.

This is what differentiates this tool from a generic threat intel aggregator:
- Payment rail risk assessment (ACH, Wire, SWIFT, RTP)
- Fraud typology classification (BEC, ATO, Insider, etc.)
- Compliance flag generation (GLBA, PCI-DSS, Nacha 2026, BSA/AML)
"""

from models import PaymentRiskScore

# ─── Payment Fraud IOC Watchlist ────────────────────────────────────────────
# Curated from CISA advisories, FBI IC3 reports, FS-ISAC bulletins, and
# public threat reports relevant to payment fraud and banking trojans.
# Use these as starting points for payment fraud threat hunting.

PAYMENT_FRAUD_IOC_WATCHLIST = [
    {
        "ioc": "185.220.101.47",
        "ioc_type": "ip",
        "description": "Known Tor exit node used in BEC campaigns targeting corporate treasury",
        "source": "FBI IC3 Advisory 2024",
        "fraud_type": "BEC",
        "payment_rails": ["Wire", "ACH"],
    },
    {
        "ioc": "update-microsoft-secure.com",
        "ioc_type": "domain",
        "description": "Phishing domain impersonating Microsoft 365 login — credential harvesting for payment portal ATO",
        "source": "CISA AA23-208A",
        "fraud_type": "Account Takeover",
        "payment_rails": ["Wire", "ACH", "RTP"],
    },
    {
        "ioc": "44a8c2b5f8e4d1c3b7a9f2e6d0c4b8a1",
        "ioc_type": "hash",
        "description": "Banking trojan dropper (Dridex variant) targeting corporate banking portals",
        "source": "FS-ISAC Bulletin Q3-2024",
        "fraud_type": "Banking Trojan",
        "payment_rails": ["Wire", "ACH", "SWIFT"],
    },
    {
        "ioc": "91.108.4.0",
        "ioc_type": "ip",
        "description": "SWIFT-linked C2 infrastructure associated with APT38 financial operations",
        "source": "BAE Systems / SWIFT ISAC",
        "fraud_type": "Nation-State SWIFT Fraud",
        "payment_rails": ["SWIFT", "Wire"],
    },
    {
        "ioc": "payroll-secure-portal.xyz",
        "ioc_type": "domain",
        "description": "Fake payroll vendor portal used in insider recruitment / social engineering",
        "source": "Proofpoint Threat Intel 2024",
        "fraud_type": "Insider Threat / Social Engineering",
        "payment_rails": ["ACH", "Check", "Internal"],
    },
]


# ─── Keyword Mappings for Scoring ───────────────────────────────────────────

BEC_KEYWORDS = [
    "bec", "business email compromise", "phishing", "spear-phishing",
    "email fraud", "wire fraud", "ceo fraud", "invoice fraud",
    "vendor impersonation", "credential harvesting", "account takeover",
]

BANKING_TROJAN_KEYWORDS = [
    "dridex", "emotet", "trickbot", "qakbot", "icedid", "zloader",
    "ursnif", "gozi", "banking trojan", "banker", "formgrabber",
    "webinject", "man-in-the-browser", "credential stealer",
]

SWIFT_KEYWORDS = [
    "swift", "apt38", "lazarus", "financial messaging", "mt103",
    "correspondent banking", "cross-border payment",
]

ACH_KEYWORDS = [
    "ach", "nacha", "automated clearing house", "payroll fraud",
    "direct deposit", "originating depository",
]

INSIDER_KEYWORDS = [
    "insider", "privileged access", "data exfiltration", "employee fraud",
    "ghost employee", "payroll manipulation",
]

NATION_STATE_KEYWORDS = [
    "apt38", "lazarus", "fin7", "apt29", "scattered spider", "unc3944",
    "cozy bear", "carbanak", "state-sponsored",
]

HIGH_RISK_CATEGORIES = [
    "Phishing", "Fraud Orders", "Brute-Force", "Hacking",
    "Web App Attack", "Spoofing", "fraud",
]

HIGH_RISK_GEO = ["RU", "KP", "CN", "IR", "NG", "RO"]  # High-risk country codes for payment fraud


def score_payment_risk(ioc_result: dict) -> dict:
    """
    Compute a payment-fraud-specific risk score from an enriched IOC result.
    Returns a PaymentRiskScore with fraud typologies, rail exposure, and compliance flags.
    """
    score = 0
    payment_rails = set()
    fraud_typologies = set()
    compliance_flags = set()
    rationale = []

    # Collect all text content for keyword matching
    all_tags = ioc_result.get("tags", [])
    all_malware = [m.lower() for m in ioc_result.get("malware_families", [])]
    all_actors = [a.lower() for a in ioc_result.get("threat_actors", [])]
    all_categories = []
    all_text = " ".join(all_tags + all_malware + all_actors).lower()

    # Pull feed-level data
    for feed in ioc_result.get("feeds", []):
        if isinstance(feed, dict):
            all_categories.extend([c.lower() for c in feed.get("categories", [])])
            all_tags.extend(feed.get("tags", []))

    all_text += " " + " ".join(all_categories)

    # ── Base score from aggregate maliciousness ──────────────────────────────
    agg_score = ioc_result.get("aggregate_score", 0)
    if agg_score >= 70:
        score += 40
        rationale.append(f"High aggregate maliciousness score ({agg_score}/100) across feeds")
    elif agg_score >= 40:
        score += 25
        rationale.append(f"Moderate maliciousness score ({agg_score}/100)")
    elif agg_score >= 10:
        score += 10

    # ── BEC / Wire Fraud ────────────────────────────────────────────────────
    if any(kw in all_text for kw in BEC_KEYWORDS):
        score += 20
        fraud_typologies.add("Business Email Compromise (BEC)")
        payment_rails.update(["Wire", "ACH"])
        compliance_flags.update(["GLBA", "Nacha 2026"])
        rationale.append("IOC associated with BEC / wire fraud keywords")

    # ── Banking Trojans ─────────────────────────────────────────────────────
    matched_trojans = [kw for kw in BANKING_TROJAN_KEYWORDS if kw in all_text]
    if matched_trojans:
        score += 25
        fraud_typologies.add("Banking Trojan / Credential Theft")
        payment_rails.update(["Wire", "ACH", "RTP"])
        compliance_flags.update(["GLBA", "PCI-DSS"])
        rationale.append(f"Banking trojan families detected: {', '.join(matched_trojans[:3])}")

    # ── SWIFT / Nation-State ─────────────────────────────────────────────────
    if any(kw in all_text for kw in SWIFT_KEYWORDS):
        score += 30
        fraud_typologies.add("SWIFT / Financial Messaging Fraud")
        payment_rails.update(["SWIFT", "Wire"])
        compliance_flags.update(["BSA/AML", "GLBA"])
        rationale.append("IOC linked to SWIFT or nation-state financial attack infrastructure")

    # ── ACH / Payroll Fraud ──────────────────────────────────────────────────
    if any(kw in all_text for kw in ACH_KEYWORDS):
        score += 15
        fraud_typologies.add("ACH / Payroll Fraud")
        payment_rails.add("ACH")
        compliance_flags.add("Nacha 2026")
        rationale.append("IOC associated with ACH or payroll fraud activity")

    # ── Insider Threat ───────────────────────────────────────────────────────
    if any(kw in all_text for kw in INSIDER_KEYWORDS):
        score += 15
        fraud_typologies.add("Insider Threat")
        payment_rails.update(["ACH", "Internal", "Check"])
        compliance_flags.update(["SOX", "GLBA"])
        rationale.append("IOC associated with insider threat or privileged access abuse")

    # ── Nation-State Actor Attribution ──────────────────────────────────────
    if any(kw in all_text for kw in NATION_STATE_KEYWORDS):
        score += 20
        fraud_typologies.add("Nation-State Financial Threat")
        compliance_flags.add("BSA/AML")
        rationale.append("Attribution to known nation-state financial threat actor")

    # ── High-Risk Geolocation ────────────────────────────────────────────────
    geo = ioc_result.get("geo")
    if geo and isinstance(geo, dict):
        cc = geo.get("country_code", "")
        if cc in HIGH_RISK_GEO:
            score += 10
            rationale.append(f"Origin country ({cc}) is high-risk for payment fraud")
        if geo.get("is_tor"):
            score += 15
            fraud_typologies.add("Anonymization Infrastructure")
            rationale.append("IOC is a Tor exit node — commonly used in BEC fraud")
        if geo.get("is_vpn"):
            score += 5

    # ── High-Risk Abuse Categories ───────────────────────────────────────────
    matched_cats = [c for c in HIGH_RISK_CATEGORIES if c.lower() in all_text]
    if matched_cats:
        score += 10
        rationale.append(f"High-risk abuse categories: {', '.join(matched_cats[:3])}")

    # ── Compliance defaults if payment rails are set ─────────────────────────
    if "Wire" in payment_rails or "ACH" in payment_rails:
        compliance_flags.add("GLBA")
    if "SWIFT" in payment_rails:
        compliance_flags.update(["BSA/AML", "SWIFT CSCF"])
    if any(r in payment_rails for r in ["Wire", "ACH", "RTP"]):
        compliance_flags.add("PCI-DSS")

    score = min(score, 100)

    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    return PaymentRiskScore(
        score=score,
        level=level,
        payment_rails_at_risk=sorted(payment_rails),
        fraud_typologies=sorted(fraud_typologies),
        compliance_flags=sorted(compliance_flags),
        rationale=rationale if rationale else ["No payment fraud indicators detected"],
    ).model_dump()
