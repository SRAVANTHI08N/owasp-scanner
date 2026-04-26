import React, { useState, useEffect, useRef, useCallback } from "react";
import "./App.css";

const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:5000";

const SEVERITY_META = {
  CRITICAL: { color: "#ff3d71", bg: "rgba(255,61,113,0.12)", icon: "◈" },
  HIGH:     { color: "#ff6b35", bg: "rgba(255,107,53,0.12)", icon: "◆" },
  MEDIUM:   { color: "#ffd600", bg: "rgba(255,214,0,0.10)",  icon: "◇" },
  LOW:      { color: "#39ff14", bg: "rgba(57,255,20,0.10)",  icon: "○" },
};

const VERDICT_META = {
  CRITICAL:  { color: "#ff3d71", label: "CRITICAL RISK" },
  "HIGH RISK":{ color: "#ff6b35", label: "HIGH RISK" },
  MODERATE:  { color: "#ffd600", label: "MODERATE RISK" },
  "LOW RISK":{ color: "#39ff14", label: "LOW RISK" },
};

// ── Utility ──────────────────────────────────────────────────────────────────
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ── Sub-components ────────────────────────────────────────────────────────────
function GlitchTitle() {
  return (
    <div className="glitch-wrapper">
      <h1 className="glitch-title" data-text="OWASP CHECKER">OWASP CHECKER</h1>
      <p className="subtitle">// Automated Web Application Security Scanner</p>
    </div>
  );
}

function ScoreRing({ score, verdict }) {
  const meta = VERDICT_META[verdict] || VERDICT_META["LOW RISK"];
  const r = 54;
  const circ = 2 * Math.PI * r;
  const offset = circ - (score / 100) * circ;

  return (
    <div className="score-ring-wrapper">
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r={r} fill="none" stroke="var(--border)" strokeWidth="8" />
        <circle
          cx="70" cy="70" r={r}
          fill="none"
          stroke={meta.color}
          strokeWidth="8"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform="rotate(-90 70 70)"
          style={{ transition: "stroke-dashoffset 1.2s ease", filter: `drop-shadow(0 0 6px ${meta.color})` }}
        />
        <text x="70" y="65" textAnchor="middle" fill={meta.color} fontSize="26" fontFamily="'Share Tech Mono'" fontWeight="bold">
          {score}
        </text>
        <text x="70" y="83" textAnchor="middle" fill="var(--text-muted)" fontSize="10" fontFamily="'Share Tech Mono'">
          RISK SCORE
        </text>
      </svg>
      <div className="verdict-label" style={{ color: meta.color }}>
        {meta.label}
      </div>
    </div>
  );
}

function ResultRow({ item, index }) {
  const [expanded, setExpanded] = useState(false);
  const sev = SEVERITY_META[item.severity] || SEVERITY_META.LOW;

  return (
    <div
      className={`result-row ${item.vulnerable ? "is-vuln" : "is-safe"}`}
      style={{ animationDelay: `${index * 0.05}s` }}
      onClick={() => setExpanded(e => !e)}
    >
      <div className="result-row-header">
        <span className="result-icon" style={{ color: item.vulnerable ? sev.color : "#39ff14" }}>
          {item.vulnerable ? sev.icon : "✓"}
        </span>
        <span className="result-endpoint">{item.endpoint}</span>
        <span className="result-test">{item.test}</span>
        <span className="result-badge" style={{ color: sev.color, background: sev.bg }}>
          {item.severity}
        </span>
        <span className="result-status" style={{ color: item.vulnerable ? sev.color : "#39ff14" }}>
          {item.vulnerable ? "VULN" : "SAFE"}
        </span>
        <span className="expand-icon">{expanded ? "▲" : "▼"}</span>
      </div>
      {expanded && (
        <div className="result-detail">
          <span className="detail-label">Detail: </span>{item.detail}
        </div>
      )}
    </div>
  );
}

function Terminal({ lines }) {
  const bottomRef = useRef(null);
  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [lines]);

  return (
    <div className="terminal">
      <div className="terminal-bar">
        <span className="dot red" /><span className="dot yellow" /><span className="dot green" />
        <span className="terminal-title">scan_output.log</span>
      </div>
      <div className="terminal-body">
        {lines.map((l, i) => (
          <div key={i} className={`tline tline-${l.type}`}>
            <span className="tline-prefix">{l.prefix}</span>
            <span>{l.text}</span>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}

// ── Main App ──────────────────────────────────────────────────────────────────
export default function App() {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanId, setScanId] = useState(null);
  const [results, setResults] = useState([]);
  const [score, setScore] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [termLines, setTermLines] = useState([
    { type: "info", prefix: "[SYS] ", text: "OWASP Checker v2.0 ready." },
    { type: "info", prefix: "[SYS] ", text: "Enter target URL and initiate scan." },
  ]);
  const [phase, setPhase] = useState("idle"); // idle | scanning | done | error
  const pollRef = useRef(null);

  const addTerm = useCallback((type, prefix, text) => {
    setTermLines(prev => [...prev, { type, prefix, text }]);
  }, []);

  const startScan = async () => {
    if (!url.trim()) return;
    setPhase("scanning");
    setScanning(true);
    setResults([]);
    setScore(null);
    setVerdict(null);
    setTermLines([
      { type: "info", prefix: "[SYS] ", text: `Targeting: ${url}` },
      { type: "info", prefix: "[SYS] ", text: "Launching OWASP Top 10 scan module..." },
    ]);

    try {
      const res = await fetch(`${API_BASE}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await res.json();
      if (!data.scanId) throw new Error(data.error || "Scan failed to start");
      setScanId(data.scanId);
      addTerm("success", "[RUN] ", `Scan ID: ${data.scanId}`);
    } catch (err) {
      addTerm("error", "[ERR] ", err.message);
      setPhase("error");
      setScanning(false);
    }
  };

  // Poll for results
  useEffect(() => {
    if (!scanId) return;
    let lastResultCount = 0;

    const poll = async () => {
      try {
        const res = await fetch(`${API_BASE}/api/scan/${scanId}`);
        const data = await res.json();

        // Stream new results into terminal
        if (data.results.length > lastResultCount) {
          const newItems = data.results.slice(lastResultCount);
          newItems.forEach(item => {
            const t = item.vulnerable ? "error" : "success";
            const prefix = item.vulnerable
              ? `[${item.severity}] `
              : "[SAFE] ";
            addTerm(t, prefix, `${item.endpoint} — ${item.test}`);
          });
          lastResultCount = data.results.length;
          setResults([...data.results]);
        }

        if (data.status === "completed") {
          clearInterval(pollRef.current);
          setScore(data.score);
          setVerdict(data.verdict);
          setPhase("done");
          setScanning(false);
          addTerm("info", "[SYS] ", `Scan complete. Risk score: ${data.score}/100 — ${data.verdict}`);
        } else if (data.status === "error") {
          clearInterval(pollRef.current);
          addTerm("error", "[ERR] ", data.error || "Scan failed");
          setPhase("error");
          setScanning(false);
        }
      } catch {
        // network hiccup, keep polling
      }
    };

    pollRef.current = setInterval(poll, 1500);
    return () => clearInterval(pollRef.current);
  }, [scanId, addTerm]);

  const reset = () => {
    setPhase("idle");
    setUrl("");
    setScanId(null);
    setResults([]);
    setScore(null);
    setVerdict(null);
    setTermLines([
      { type: "info", prefix: "[SYS] ", text: "OWASP Checker v2.0 ready." },
      { type: "info", prefix: "[SYS] ", text: "Enter target URL and initiate scan." },
    ]);
  };

  const vulnCount = results.filter(r => r.vulnerable).length;
  const safeCount = results.filter(r => !r.vulnerable).length;

  return (
    <div className="app">
      {/* Header */}
      <header className="app-header">
        <GlitchTitle />
        <div className="header-badges">
          <span className="badge">OWASP Top 10</span>
          <span className="badge">XSS</span>
          <span className="badge">SQLi</span>
          <span className="badge">CSRF</span>
          <span className="badge">Security Headers</span>
        </div>
      </header>

      <main className="app-main">
        {/* Scan Form */}
        <section className="scan-panel">
          <div className="panel-label">// TARGET ACQUISITION</div>
          <div className="scan-form">
            <div className="input-wrapper">
              <span className="input-prefix">URL://</span>
              <input
                className="url-input"
                type="text"
                placeholder="http://testphp.vulnweb.com"
                value={url}
                onChange={e => setUrl(e.target.value)}
                onKeyDown={e => e.key === "Enter" && !scanning && startScan()}
                disabled={scanning}
              />
            </div>
            {phase !== "done" && phase !== "error" ? (
              <button
                className={`scan-btn ${scanning ? "scanning" : ""}`}
                onClick={startScan}
                disabled={scanning || !url.trim()}
              >
                {scanning ? (
                  <><span className="spin">◌</span> SCANNING…</>
                ) : (
                  "⚡ LAUNCH SCAN"
                )}
              </button>
            ) : (
              <button className="scan-btn reset-btn" onClick={reset}>
                ↺ NEW SCAN
              </button>
            )}
          </div>

          {/* Warning */}
          <div className="warning-bar">
            <span className="warn-icon">⚠</span>
            Only scan systems you own or have explicit written permission to test.
            Unauthorized scanning may be illegal.
          </div>
        </section>

        {/* Results layout */}
        {phase !== "idle" && (
          <div className="results-layout">
            {/* Left: Terminal */}
            <div className="left-col">
              <Terminal lines={termLines} />

              {/* Stats bar */}
              {results.length > 0 && (
                <div className="stats-bar">
                  <div className="stat">
                    <span className="stat-value vuln">{vulnCount}</span>
                    <span className="stat-label">Vulnerabilities</span>
                  </div>
                  <div className="stat-divider" />
                  <div className="stat">
                    <span className="stat-value safe">{safeCount}</span>
                    <span className="stat-label">Passed</span>
                  </div>
                  <div className="stat-divider" />
                  <div className="stat">
                    <span className="stat-value">{results.length}</span>
                    <span className="stat-label">Total Checks</span>
                  </div>
                </div>
              )}
            </div>

            {/* Right: Score + findings */}
            <div className="right-col">
              {phase === "done" && score !== null && (
                <div className="score-section">
                  <ScoreRing score={score} verdict={verdict} />
                </div>
              )}

              {results.length > 0 && (
                <div className="findings-panel">
                  <div className="panel-label">// FINDINGS ({results.length})</div>
                  <div className="findings-list">
                    {results.map((item, i) => (
                      <ResultRow key={i} item={item} index={i} />
                    ))}
                  </div>
                </div>
              )}

              {/* Recommendations */}
              {phase === "done" && vulnCount > 0 && (
                <div className="reco-panel">
                  <div className="panel-label">// REMEDIATION ROADMAP</div>
                  <div className="reco-list">
                    <div className="reco-item">
                      <span className="reco-num">01</span>
                      <div>
                        <strong>Input Validation & Output Encoding</strong>
                        <p>Sanitize all user input server-side; HTML-encode output to prevent XSS.</p>
                      </div>
                    </div>
                    <div className="reco-item">
                      <span className="reco-num">02</span>
                      <div>
                        <strong>Parameterized Queries / Prepared Statements</strong>
                        <p>Never concatenate user input into SQL strings. Use ORM or prepared statements.</p>
                      </div>
                    </div>
                    <div className="reco-item">
                      <span className="reco-num">03</span>
                      <div>
                        <strong>CSRF Tokens on All State-Changing Forms</strong>
                        <p>Generate per-session unpredictable tokens and validate them server-side.</p>
                      </div>
                    </div>
                    <div className="reco-item">
                      <span className="reco-num">04</span>
                      <div>
                        <strong>Security Response Headers</strong>
                        <p>Set CSP, X-Frame-Options, X-Content-Type-Options, and HSTS headers.</p>
                      </div>
                    </div>
                    <div className="reco-item">
                      <span className="reco-num">05</span>
                      <div>
                        <strong>Remove Sensitive File Exposure</strong>
                        <p>Block access to .env, .git, config files via web server rules.</p>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      <footer className="app-footer">
        <span>OWASP Checker</span>
        <span className="footer-sep">|</span>
        <span>Built for educational &amp; authorized testing purposes only</span>
        <span className="footer-sep">|</span>
        <a href="https://owasp.org/Top10/" target="_blank" rel="noreferrer">OWASP Top 10 →</a>
      </footer>
    </div>
  );
}
