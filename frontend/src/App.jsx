import { useState, useEffect } from "react";
import SearchBar from "./components/SearchBar";
import IOCResult from "./components/IOCResult";
import FeedStatus from "./components/FeedStatus";
import Watchlist from "./components/Watchlist";

const API_BASE = "http://localhost:8000";

export default function App() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [feedStatuses, setFeedStatuses] = useState([]);
  const [activeTab, setActiveTab] = useState("search"); // search | watchlist | feeds
  const [searchHistory, setSearchHistory] = useState([]);

  useEffect(() => {
    fetchFeedStatus();
  }, []);

  async function fetchFeedStatus() {
    try {
      const res = await fetch(`${API_BASE}/api/feeds/status`);
      const data = await res.json();
      setFeedStatuses(data);
    } catch {
      // Backend not running — show demo state
      setFeedStatuses([
        { name: "AbuseIPDB", status: "UNCONFIGURED", api_key_configured: false, ioc_types_supported: ["ip"], description: "Community-driven IP abuse database." },
        { name: "VirusTotal", status: "UNCONFIGURED", api_key_configured: false, ioc_types_supported: ["ip", "domain", "hash", "url"], description: "Multi-vendor antivirus aggregator." },
        { name: "AlienVault OTX", status: "UNCONFIGURED", api_key_configured: false, ioc_types_supported: ["ip", "domain", "hash", "url"], description: "Open community threat exchange with geolocation." },
      ]);
    }
  }

  async function handleSearch(ioc) {
    if (!ioc.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    setActiveTab("search");

    try {
      const res = await fetch(`${API_BASE}/api/enrich?ioc=${encodeURIComponent(ioc)}`);
      if (!res.ok) throw new Error(`API error: ${res.status}`);
      const data = await res.json();
      setResult(data);
      setSearchHistory(prev => [{ ioc, verdict: data.verdict, score: data.aggregate_score, ts: new Date() }, ...prev.slice(0, 9)]);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  const configuredFeeds = feedStatuses.filter(f => f.api_key_configured).length;

  return (
    <div className="app">
      {/* Header */}
      <header className="header">
        <div className="header-left">
          <div className="header-logo">
            <svg width="20" height="20" viewBox="0 0 20 20" fill="none" className="header-logo-icon">
              <circle cx="10" cy="10" r="9" stroke="currentColor" strokeWidth="1.5"/>
              <circle cx="10" cy="10" r="4" stroke="currentColor" strokeWidth="1.5"/>
              <path d="M10 1v4M10 15v4M1 10h4M15 10h4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/>
            </svg>
            <span className="header-logo-text">THREAT INTEL</span>
            <span className="header-logo-divider">·</span>
            <span className="header-logo-sub">Payment Fraud Edition</span>
          </div>
        </div>
        <div className="header-center">
          <SearchBar onSearch={handleSearch} loading={loading} />
        </div>
        <div className="header-right">
          <div className={`feed-indicator ${configuredFeeds === 0 ? "unconfigured" : configuredFeeds < 3 ? "partial" : "full"}`}>
            <span className="feed-dot" />
            <span>{configuredFeeds}/{feedStatuses.length} feeds active</span>
          </div>
        </div>
      </header>

      {/* Tab bar */}
      <div className="tab-bar">
        <button className={`tab-btn ${activeTab === "search" ? "active" : ""}`} onClick={() => setActiveTab("search")}>
          IOC Lookup
        </button>
        <button className={`tab-btn ${activeTab === "watchlist" ? "active" : ""}`} onClick={() => setActiveTab("watchlist")}>
          Payment Fraud Watchlist
        </button>
        <button className={`tab-btn ${activeTab === "feeds" ? "active" : ""}`} onClick={() => setActiveTab("feeds")}>
          Feed Status
        </button>
        {searchHistory.length > 0 && (
          <div className="history-strip">
            <span className="history-label">RECENT:</span>
            {searchHistory.slice(0, 5).map((h, i) => (
              <button
                key={i}
                className={`history-chip verdict-${h.verdict?.toLowerCase().replace(" ", "-")}`}
                onClick={() => handleSearch(h.ioc)}
                title={`${h.verdict} · Score: ${h.score}`}
              >
                {h.ioc.length > 20 ? h.ioc.slice(0, 18) + "…" : h.ioc}
              </button>
            ))}
          </div>
        )}
      </div>

      <main className="main">
        {activeTab === "search" && (
          <div className="search-view">
            {!loading && !result && !error && (
              <div className="empty-state">
                <div className="empty-icon">⬡</div>
                <div className="empty-title">Enter an IOC to begin enrichment</div>
                <div className="empty-sub">Supports IPv4 addresses, domains, MD5/SHA1/SHA256 hashes</div>
                <div className="empty-examples">
                  <span className="example-label">Try:</span>
                  {["185.220.101.47", "update-microsoft-secure.com", "44a8c2b5f8e4d1c3b7a9f2e6d0c4b8a1"].map(ex => (
                    <button key={ex} className="example-chip" onClick={() => handleSearch(ex)}>{ex}</button>
                  ))}
                </div>
              </div>
            )}
            {loading && (
              <div className="loading-state">
                <div className="loader-ring" />
                <div className="loader-text">Querying threat intelligence feeds…</div>
                <div className="loader-feeds">
                  {["AbuseIPDB", "VirusTotal", "AlienVault OTX"].map((f, i) => (
                    <div key={f} className="loader-feed" style={{ animationDelay: `${i * 0.3}s` }}>
                      <span className="loader-feed-dot" />
                      {f}
                    </div>
                  ))}
                </div>
              </div>
            )}
            {error && (
              <div className="error-state">
                <div className="error-title">Query Failed</div>
                <div className="error-msg">{error}</div>
                <div className="error-hint">Make sure the backend is running: <code>uvicorn main:app --reload</code></div>
              </div>
            )}
            {result && !loading && <IOCResult result={result} />}
          </div>
        )}

        {activeTab === "watchlist" && <Watchlist onSearch={handleSearch} />}
        {activeTab === "feeds" && <FeedStatus statuses={feedStatuses} onRefresh={fetchFeedStatus} />}
      </main>
    </div>
  );
}
