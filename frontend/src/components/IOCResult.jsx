const VERDICT_CONFIG = {
  "MALICIOUS":  { color: "#e8354a", bg: "rgba(232,53,74,0.08)",   border: "rgba(232,53,74,0.25)",  icon: "⬛" },
  "SUSPICIOUS": { color: "#f0832a", bg: "rgba(240,131,42,0.08)",  border: "rgba(240,131,42,0.25)", icon: "⬡" },
  "LOW RISK":   { color: "#e8c840", bg: "rgba(232,200,64,0.08)",  border: "rgba(232,200,64,0.2)",  icon: "◈" },
  "CLEAN":      { color: "#22c55e", bg: "rgba(34,197,94,0.08)",   border: "rgba(34,197,94,0.2)",   icon: "◉" },
  "UNKNOWN":    { color: "#7c93b0", bg: "rgba(124,147,176,0.08)", border: "rgba(124,147,176,0.2)", icon: "○" },
};

const RAIL_COLOR = {
  Wire: "#e8354a", SWIFT: "#c43060", ACH: "#f0832a",
  RTP: "#8b5cf6", Check: "#6b7280", Internal: "#4db8c8",
};

const PAYMENT_RISK_COLOR = {
  CRITICAL: "#e8354a", HIGH: "#f0832a", MEDIUM: "#e8c840", LOW: "#22c55e",
};

export default function IOCResult({ result }) {
  const vc = VERDICT_CONFIG[result.verdict] || VERDICT_CONFIG["UNKNOWN"];
  const pr = result.payment_risk;

  return (
    <div className="ioc-result">

      {/* ── Top verdict bar ── */}
      <div className="verdict-bar" style={{ background: vc.bg, borderColor: vc.border }}>
        <div className="verdict-left">
          <div className="verdict-ioc-type">{result.ioc_type?.toUpperCase()}</div>
          <div className="verdict-ioc">{result.ioc}</div>
          {result.from_cache && <span className="cache-badge">CACHED</span>}
        </div>
        <div className="verdict-center">
          <div className="verdict-score-ring" style={{ "--vc": vc.color, "--pct": `${result.aggregate_score}%` }}>
            <div className="score-inner">
              <div className="score-num" style={{ color: vc.color }}>{result.aggregate_score}</div>
              <div className="score-label">/ 100</div>
            </div>
          </div>
        </div>
        <div className="verdict-right">
          <div className="verdict-badge" style={{ color: vc.color, borderColor: vc.border }}>
            {result.verdict}
          </div>
          <div className="verdict-meta">
            {result.sources_with_hits}/{result.sources_queried} feeds · {result.query_time_ms}ms
          </div>
        </div>
      </div>

      <div className="result-grid">

        {/* ── Payment Risk ── */}
        {pr && (
          <div className="result-card payment-risk-card" style={{ "--prc": PAYMENT_RISK_COLOR[pr.level] }}>
            <div className="card-title">
              PAYMENT FRAUD RISK
              <span className="payment-risk-level" style={{ color: PAYMENT_RISK_COLOR[pr.level], borderColor: PAYMENT_RISK_COLOR[pr.level] + "60" }}>
                {pr.level}
              </span>
              <span className="payment-risk-score" style={{ color: PAYMENT_RISK_COLOR[pr.level] }}>{pr.score}/100</span>
            </div>

            {pr.payment_rails_at_risk.length > 0 && (
              <div className="pr-section">
                <div className="pr-section-label">RAILS AT RISK</div>
                <div className="pr-chips">
                  {pr.payment_rails_at_risk.map(r => (
                    <span key={r} className="rail-chip" style={{ background: (RAIL_COLOR[r] || "#555") + "20", color: RAIL_COLOR[r] || "#aaa", borderColor: (RAIL_COLOR[r] || "#555") + "50" }}>{r}</span>
                  ))}
                </div>
              </div>
            )}

            {pr.fraud_typologies.length > 0 && (
              <div className="pr-section">
                <div className="pr-section-label">FRAUD TYPOLOGIES</div>
                <div className="pr-typologies">
                  {pr.fraud_typologies.map(t => (
                    <div key={t} className="typology-tag">{t}</div>
                  ))}
                </div>
              </div>
            )}

            {pr.compliance_flags.length > 0 && (
              <div className="pr-section">
                <div className="pr-section-label">COMPLIANCE FLAGS</div>
                <div className="pr-chips">
                  {pr.compliance_flags.map(c => (
                    <span key={c} className="compliance-chip">{c}</span>
                  ))}
                </div>
              </div>
            )}

            {pr.rationale.length > 0 && (
              <div className="pr-section">
                <div className="pr-section-label">RATIONALE</div>
                <ul className="rationale-list">
                  {pr.rationale.map((r, i) => <li key={i}>{r}</li>)}
                </ul>
              </div>
            )}
          </div>
        )}

        {/* ── Feed Results ── */}
        <div className="result-card feeds-card">
          <div className="card-title">FEED RESULTS</div>
          {result.feeds.map(feed => (
            <div key={feed.feed_name} className={`feed-row ${feed.error ? "feed-error" : feed.found ? "feed-hit" : "feed-clean"}`}>
              <div className="feed-row-top">
                <div className="feed-name">{feed.feed_name}</div>
                {feed.error
                  ? <span className="feed-status-badge error">ERROR</span>
                  : feed.found
                    ? <span className="feed-status-badge hit">HIT</span>
                    : <span className="feed-status-badge clean">CLEAN</span>
                }
              </div>

              {feed.error && <div className="feed-error-msg">{feed.error}</div>}

              {!feed.error && (
                <div className="feed-details">
                  {feed.abuse_confidence_score != null && (
                    <span className="feed-detail">Confidence: <strong>{feed.abuse_confidence_score}%</strong></span>
                  )}
                  {feed.malicious_votes != null && (
                    <span className="feed-detail">Malicious: <strong>{feed.malicious_votes}</strong></span>
                  )}
                  {feed.total_reports != null && feed.feed_name === "AlienVault OTX" && (
                    <span className="feed-detail">Pulses: <strong>{feed.total_reports}</strong></span>
                  )}
                  {feed.total_reports != null && feed.feed_name === "AbuseIPDB" && (
                    <span className="feed-detail">Reports: <strong>{feed.total_reports}</strong></span>
                  )}
                  {feed.last_seen && (
                    <span className="feed-detail">Last seen: <strong>{feed.last_seen?.slice(0, 10)}</strong></span>
                  )}
                </div>
              )}

              {feed.malware_families?.length > 0 && (
                <div className="feed-tags">
                  {feed.malware_families.slice(0, 4).map(m => <span key={m} className="malware-tag">{m}</span>)}
                </div>
              )}

              {feed.categories?.length > 0 && (
                <div className="feed-tags">
                  {feed.categories.slice(0, 4).map(c => <span key={c} className="category-tag">{c}</span>)}
                </div>
              )}

              {feed.raw_url && (
                <a href={feed.raw_url} target="_blank" rel="noreferrer" className="feed-source-link">
                  View source ↗
                </a>
              )}
            </div>
          ))}
        </div>

        {/* ── Geolocation ── */}
        {result.geo && (
          <div className="result-card geo-card">
            <div className="card-title">GEOLOCATION</div>
            <div className="geo-flag">{getFlag(result.geo.country_code)}</div>
            <div className="geo-country">{result.geo.country || "Unknown"}</div>
            {result.geo.city && <div className="geo-city">{result.geo.city}</div>}
            <div className="geo-grid">
              {result.geo.asn && <div className="geo-item"><span>ASN</span><strong>{result.geo.asn}</strong></div>}
              {result.geo.org && <div className="geo-item"><span>ORG</span><strong>{result.geo.org}</strong></div>}
              {result.geo.latitude && <div className="geo-item"><span>LAT</span><strong>{result.geo.latitude?.toFixed(3)}</strong></div>}
              {result.geo.longitude && <div className="geo-item"><span>LNG</span><strong>{result.geo.longitude?.toFixed(3)}</strong></div>}
            </div>
            {(result.geo.is_tor || result.geo.is_vpn || result.geo.is_datacenter) && (
              <div className="geo-flags">
                {result.geo.is_tor && <span className="geo-flag-badge tor">TOR EXIT</span>}
                {result.geo.is_vpn && <span className="geo-flag-badge vpn">VPN</span>}
                {result.geo.is_datacenter && <span className="geo-flag-badge dc">DATACENTER</span>}
              </div>
            )}
          </div>
        )}

        {/* ── Summary intel ── */}
        <div className="result-card intel-card">
          <div className="card-title">AGGREGATED INTEL</div>

          {result.threat_actors.length > 0 && (
            <div className="intel-section">
              <div className="intel-label">THREAT ACTORS</div>
              <div className="intel-chips">
                {result.threat_actors.map(a => <span key={a} className="actor-chip">{a}</span>)}
              </div>
            </div>
          )}

          {result.malware_families.length > 0 && (
            <div className="intel-section">
              <div className="intel-label">MALWARE FAMILIES</div>
              <div className="intel-chips">
                {result.malware_families.slice(0, 8).map(m => <span key={m} className="malware-chip">{m}</span>)}
              </div>
            </div>
          )}

          {result.tags.length > 0 && (
            <div className="intel-section">
              <div className="intel-label">TAGS</div>
              <div className="intel-chips">
                {result.tags.slice(0, 12).map(t => <span key={t} className="tag-chip">{t}</span>)}
              </div>
            </div>
          )}

          <div className="intel-section">
            <div className="intel-label">TIMELINE</div>
            <div className="intel-timeline">
              {result.first_seen && <div className="timeline-item"><span>First seen</span><strong>{result.first_seen?.slice(0, 10)}</strong></div>}
              {result.last_seen && <div className="timeline-item"><span>Last seen</span><strong>{result.last_seen?.slice(0, 10)}</strong></div>}
            </div>
          </div>
        </div>

      </div>
    </div>
  );
}

function getFlag(code) {
  if (!code) return "🌐";
  const codePoints = [...code.toUpperCase()].map(c => 0x1F1E6 - 65 + c.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}
