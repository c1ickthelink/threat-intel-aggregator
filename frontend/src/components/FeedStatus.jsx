const STATUS_COLOR = {
  OPERATIONAL: "#22c55e",
  DEGRADED: "#e8c840",
  DOWN: "#e8354a",
  UNCONFIGURED: "#7c93b0",
};

export default function FeedStatus({ statuses, onRefresh }) {
  return (
    <div className="feed-status-view">
      <div className="fs-header">
        <div>
          <div className="fs-title">Threat Intelligence Feed Status</div>
          <div className="fs-sub">Configure API keys in backend/.env to activate feeds</div>
        </div>
        <button className="fs-refresh-btn" onClick={onRefresh}>↻ Refresh</button>
      </div>

      <div className="fs-grid">
        {statuses.map(feed => (
          <div key={feed.name} className="fs-card">
            <div className="fs-card-header">
              <div className="fs-name">{feed.name}</div>
              <div className="fs-status-badge" style={{ color: STATUS_COLOR[feed.status], borderColor: STATUS_COLOR[feed.status] + "50" }}>
                <span className="fs-dot" style={{ background: STATUS_COLOR[feed.status] }} />
                {feed.status}
              </div>
            </div>

            <p className="fs-desc">{feed.description}</p>

            <div className="fs-meta">
              <div className="fs-meta-row">
                <span className="fs-meta-key">API KEY</span>
                <span className={`fs-meta-val ${feed.api_key_configured ? "configured" : "missing"}`}>
                  {feed.api_key_configured ? "Configured ✓" : "Not configured"}
                </span>
              </div>

              <div className="fs-meta-row">
                <span className="fs-meta-key">SUPPORTS</span>
                <div className="fs-ioc-types">
                  {feed.ioc_types_supported.map(t => (
                    <span key={t} className="fs-ioc-type">{t.toUpperCase()}</span>
                  ))}
                </div>
              </div>

              {feed.rate_limit_remaining != null && (
                <div className="fs-meta-row">
                  <span className="fs-meta-key">RATE LIMIT</span>
                  <span className="fs-meta-val">{feed.rate_limit_remaining} remaining</span>
                </div>
              )}
            </div>

            {!feed.api_key_configured && (
              <div className="fs-setup-hint">
                Add to <code>backend/.env</code> and restart the server to activate
              </div>
            )}
          </div>
        ))}
      </div>

      <div className="fs-setup-guide">
        <div className="setup-title">QUICK SETUP — All three feeds offer free API keys</div>
        <div className="setup-steps">
          {[
            { feed: "AbuseIPDB", url: "https://www.abuseipdb.com/register", key: "ABUSEIPDB_API_KEY", limit: "1,000 req/day" },
            { feed: "VirusTotal", url: "https://www.virustotal.com/gui/join-us", key: "VIRUSTOTAL_API_KEY", limit: "4 req/min, 500/day" },
            { feed: "AlienVault OTX", url: "https://otx.alienvault.com/", key: "OTX_API_KEY", limit: "Generous free tier" },
          ].map(step => (
            <div key={step.feed} className="setup-step">
              <div className="setup-step-feed">{step.feed}</div>
              <div className="setup-step-detail">
                1. Sign up at <a href={step.url} target="_blank" rel="noreferrer">{step.url}</a>
              </div>
              <div className="setup-step-detail">2. Copy API key → <code>backend/.env</code>: <code>{step.key}=your_key</code></div>
              <div className="setup-step-limit">Free limit: {step.limit}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
