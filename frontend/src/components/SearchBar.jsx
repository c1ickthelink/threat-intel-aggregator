import { useState } from "react";

export default function SearchBar({ onSearch, loading }) {
  const [value, setValue] = useState("");

  function handleSubmit(e) {
    e.preventDefault();
    if (value.trim()) onSearch(value.trim());
  }

  return (
    <form className="search-bar" onSubmit={handleSubmit}>
      <div className="search-input-wrap">
        <svg className="search-icon" width="14" height="14" viewBox="0 0 14 14" fill="none">
          <circle cx="6" cy="6" r="4.5" stroke="currentColor" strokeWidth="1.5"/>
          <path d="M10 10l2.5 2.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/>
        </svg>
        <input
          className="search-input"
          value={value}
          onChange={e => setValue(e.target.value)}
          placeholder="IP address, domain, or file hash…"
          disabled={loading}
          spellCheck={false}
          autoComplete="off"
        />
        {value && (
          <button type="button" className="search-clear" onClick={() => setValue("")}>✕</button>
        )}
      </div>
      <button type="submit" className="search-btn" disabled={loading || !value.trim()}>
        {loading ? <span className="btn-spinner" /> : "ENRICH"}
      </button>
    </form>
  );
}
