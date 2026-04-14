const RAIL_COLOR = {
  Wire: "#e8354a", SWIFT: "#c43060", ACH: "#f0832a",
  RTP: "#8b5cf6", Check: "#6b7280", Internal: "#4db8c8",
};

const FRAUD_TYPE_COLOR = {
  "BEC": "#e8354a",
  "Account Takeover": "#f0832a",
  "Banking Trojan": "#e8c840",
  "Nation-State SWIFT Fraud": "#c43060",
  "Insider Threat / Social Engineering": "#8b5cf6",
};

const WATCHLIST = [
  {
    ioc: "185.220.101.47",
    ioc_type: "ip",
    description: "Known Tor exit node used in BEC campaigns targeting corporate treasury departments. Associated with credential stuffing attacks on banking portals.",
    source: "FBI IC3 Advisory 2024",
    fraud_type: "BEC",
    payment_rails: ["Wire", "ACH"],
    priority: "CRITICAL",
  },
  {
    ioc: "update-microsoft-secure.com",
    ioc_type: "domain",
    description: "Phishing domain impersonating Microsoft 365 login portal. Used for credential harvesting to gain access to payment portals via SSO. Registered 14 days before first observed use.",
    source: "CISA AA23-208A",
    fraud_type: "Account Takeover",
    payment_rails: ["Wire", "ACH", "RTP"],
    priority: "HIGH",
  },
  {
    ioc: "44a8c2b5f8e4d1c3b7a9f2e6d0c4b8a1",
    ioc_type: "hash",
    description: "Banking trojan dropper (Dridex variant) targeting corporate banking portals. Deployed via malicious macro in Word document posing as invoice attachment.",
    source: "FS-ISAC Bulletin Q3-2024",
    fraud_type: "Banking Trojan",
    payment_rails: ["Wire", "ACH", "SWIFT"],
    priority: "CRITICAL",
  },
  {
    ioc: "91.108.4.0",
    ioc_type: "ip",
    description: "SWIFT-linked C2 infrastructure associated with APT38 (Lazarus Group) financial operations. Used in sustained access campaigns against SWIFT member institutions.",
    source: "BAE Systems / SWIFT ISAC",
    fraud_type: "Nation-State SWIFT Fraud",
    payment_rails: ["SWIFT", "Wire"],
    priority: "CRITICAL",
  },
  {
    ioc: "payroll-secure-portal.xyz",
    ioc_type: "domain",
    description: "Fake payroll vendor portal used in social engineering campaigns targeting finance employees. Collects credentials used to initiate fraudulent ACH payroll changes.",
    source: "Proofpoint Threat Intel 2024",
    fraud_type: "Insider Threat / Social Engineering",
    payment_rails: ["ACH", "Check", "Internal"],
    priority: "HIGH",
  },
];

const PRIORITY_COLOR = { CRITICAL: "#e8354a", HIGH: "#f0832a", MEDIUM: "#e8c840", LOW: "#22c55e" };

export default function Watchlist({ onSearch }) {
  return (
    <div className="watchlist">
      <div className="watchlist-header">
        <div>
          <div className="watchlist-title">Payment Fraud IOC Watchlist</div>
          <div className="watchlist-sub">
            Curated from CISA, FBI IC3, FS-ISAC, and public threat reports. Click any IOC to enrich against all feeds.
          </div>
        </div>
        <div className="watchlist-count">{WATCHLIST.length} IOCs</div>
      </div>

      <div className="watchlist-grid">
        {WATCHLIST.map((item, i) => (
          <div
            key={i}
            className="wl-card"
            style={{ "--pc": PRIORITY_COLOR[item.priority] }}
          >
            <div className="wl-card-accent" />
            <div className="wl-card-header">
              <div className="wl-left">
                <span className="wl-ioc-type">{item.ioc_type.toUpperCase()}</span>
                <span className="wl-priority" style={{ color: PRIORITY_COLOR[item.priority], borderColor: PRIORITY_COLOR[item.priority] + "50" }}>
                  {item.priority}
                </span>
              </div>
              <button className="wl-enrich-btn" onClick={() => onSearch(item.ioc)}>
                Enrich ↗
              </button>
            </div>

            <div className="wl-ioc">{item.ioc}</div>

            <div className="wl-fraud-type" style={{ color: FRAUD_TYPE_COLOR[item.fraud_type] || "#7c93b0" }}>
              {item.fraud_type}
            </div>

            <p className="wl-desc">{item.description}</p>

            <div className="wl-footer">
              <div className="wl-rails">
                {item.payment_rails.map(r => (
                  <span key={r} className="wl-rail" style={{ background: (RAIL_COLOR[r] || "#555") + "18", color: RAIL_COLOR[r] || "#aaa", borderColor: (RAIL_COLOR[r] || "#555") + "40" }}>
                    {r}
                  </span>
                ))}
              </div>
              <div className="wl-source">{item.source}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
