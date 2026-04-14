# Threat Intel Aggregator — Payment Fraud Edition

### IOC Lookup View
![IOC Lookup](./ioc-lookup-preview.png)

### Payment Fraud Watchlist View
![Watchlist](./payment-fraud-watchlist-preview.png)

### Feed Status View
![Feed Status](./feed-status-preview.png)

A full-stack threat intelligence feed aggregator tailored for financial institutions and payment platforms. Queries AbuseIPDB, VirusTotal, and AlienVault OTX concurrently, then enriches results with a **payment fraud scoring layer** that identifies risk to specific payment rails, fraud typologies, and compliance frameworks.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  React Frontend  (Vite · localhost:5173)                     │
│  ┌────────────┐ ┌──────────────┐ ┌──────────────────────┐  │
│  │ IOC Search │ │  Watchlist   │ │    Feed Status        │  │
│  └────────────┘ └──────────────┘ └──────────────────────┘  │
└────────────────────────┬────────────────────────────────────┘
                         │ HTTP (FastAPI)
┌────────────────────────▼────────────────────────────────────┐
│  Python Backend  (FastAPI · localhost:8000)                  │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  IOC Aggregator  (concurrent asyncio queries)         │   │
│  │  ┌───────────┐  ┌─────────────┐  ┌───────────────┐  │   │
│  │  │ AbuseIPDB │  │ VirusTotal  │  │ AlienVault OTX│  │   │
│  │  └───────────┘  └─────────────┘  └───────────────┘  │   │
│  └──────────────────────────────────────────────────────┘   │
│                          │                                   │
│  ┌───────────────────────▼──────────────────────────────┐   │
│  │  Payment Fraud Enrichment Layer  (Bottomline-specific) │   │
│  │  • Payment rail risk (ACH, Wire, SWIFT, RTP, Check)   │   │
│  │  • Fraud typology classification (BEC, ATO, Trojan)   │   │
│  │  • Compliance flags (GLBA, PCI-DSS, Nacha 2026, AML)  │   │
│  │  • Behavioral keyword scoring                         │   │
│  └──────────────────────────────────────────────────────┘   │
│                          │                                   │
│  ┌───────────────────────▼──────────────────────────────┐   │
│  │  In-Memory Cache  (TTL: 1 hour — swap Redis in prod)  │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## Quick Start (Manual)

### 1. Backend

```bash
cd backend
cp .env.example .env
# Add your API keys to .env

python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
# → http://localhost:8000
# → Swagger docs: http://localhost:8000/docs
```

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173
```

### Or: Docker Compose (both services)

```bash
cp backend/.env.example backend/.env
# Add your API keys to backend/.env

docker-compose up --build
# Frontend → http://localhost:5173
# Backend  → http://localhost:8000
```

---

## API Keys — All Free

| Feed | Sign-Up URL | Key Name | Free Limit |
|---|---|---|---|
| AbuseIPDB | https://www.abuseipdb.com/register | `ABUSEIPDB_API_KEY` | 1,000 req/day |
| VirusTotal | https://www.virustotal.com/gui/join-us | `VIRUSTOTAL_API_KEY` | 4 req/min, 500/day |
| AlienVault OTX | https://otx.alienvault.com/ | `OTX_API_KEY` | Generous free tier |

Add all three to `backend/.env`. The app works with any combination — unconfigured feeds are gracefully skipped.

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/enrich?ioc=<value>` | Enrich a single IOC |
| GET | `/api/bulk-enrich?iocs=<csv>` | Enrich up to 10 IOCs concurrently |
| GET | `/api/feeds/status` | Feed operational status and config |
| GET | `/api/recent-iocs` | Payment fraud watchlist IOCs |

**Swagger UI:** `http://localhost:8000/docs`

---

## IOC Type Support

| Type | Auto-Detected? | AbuseIPDB | VirusTotal | OTX |
|---|---|---|---|---|
| IPv4 | ✓ | ✓ | ✓ | ✓ |
| Domain | ✓ | ✗ | ✓ | ✓ |
| MD5/SHA1/SHA256 | ✓ | ✗ | ✓ | ✓ |
| URL | via prefix | ✗ | ✓ | ✓ |

---

## Payment Fraud Scoring — The Bottomline Layer

The `enrichment/payment_context.py` module is the key differentiator. After aggregating raw feed data, it scores each IOC for payment fraud relevance by:

1. **Keyword matching** against BEC, banking trojan, SWIFT, ACH, insider threat, and nation-state indicator sets
2. **Geolocation risk** — elevated scores for high-risk origin countries and Tor/VPN infrastructure
3. **Category scoring** — AbuseIPDB high-risk categories weighted by payment fraud relevance
4. **Feed score weighting** — VirusTotal (40%), AbuseIPDB (35%), OTX pulse count (25%)

Output per IOC:
- **Payment Risk Score** (0-100) with level: LOW / MEDIUM / HIGH / CRITICAL
- **Payment Rails at Risk** — which of ACH, Wire, SWIFT, RTP, Check, Internal are exposed
- **Fraud Typologies** — BEC, Account Takeover, Banking Trojan, SWIFT Fraud, Insider Threat
- **Compliance Flags** — GLBA, PCI-DSS, Nacha 2026, BSA/AML, SOX
- **Rationale** — bullet-point explanation of how the score was derived

---

## Project Structure

```
threat-intel-aggregator/
├── backend/
│   ├── main.py                    # FastAPI app, route definitions
│   ├── models.py                  # Pydantic models for all responses
│   ├── cache.py                   # In-memory TTL cache
│   ├── feeds/
│   │   ├── aggregator.py          # Orchestrates concurrent feed queries
│   │   ├── abuseipdb.py           # AbuseIPDB API client
│   │   ├── virustotal.py          # VirusTotal v3 API client
│   │   ├── otx.py                 # AlienVault OTX API client
│   │   └── feed_stats.py          # Feed status endpoint
│   ├── enrichment/
│   │   └── payment_context.py     # Payment fraud scoring (Bottomline-specific)
│   ├── requirements.txt
│   ├── Dockerfile
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── SearchBar.jsx      # IOC input with auto-type detection
│   │   │   ├── IOCResult.jsx      # Full enrichment result display
│   │   │   ├── Watchlist.jsx      # Payment fraud IOC watchlist
│   │   │   └── FeedStatus.jsx     # Feed health and setup guide
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── styles.css
│   ├── index.html
│   ├── package.json
│   ├── Dockerfile
│   └── vite.config.js
├── docker-compose.yml
└── README.md
```

---

## Skills Demonstrated

- **Python async programming** — concurrent feed queries with `asyncio.gather`
- **REST API design** — FastAPI with Pydantic validation and OpenAPI docs
- **Multi-source threat intel aggregation** — normalizing disparate API response formats
- **Payment fraud domain knowledge** — IOC context specific to BEC, banking trojans, SWIFT attacks
- **React frontend** — real API integration, loading states, history, multi-tab UI
- **Caching strategy** — TTL cache with cache-busting and cache-hit indicators
- **Containerization** — Docker + Compose for reproducible dev environment

---

## Data Sources (Watchlist)

- [FBI IC3 2024 Annual Report](https://www.ic3.gov/Media/PDF/AnnualReport/2024_IC3Report.pdf)
- [CISA Alert AA23-208A (Scattered Spider)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-208a)
- [FS-ISAC Threat Bulletins](https://www.fsisac.com/resources)
- [BAE Systems / SWIFT ISAC APT38 Report](https://www.swift.com/myswift/customer-security-programme-csp)
- [Proofpoint Threat Intelligence](https://www.proofpoint.com/us/threat-reference)
