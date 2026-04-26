# 🛡️ OWASP Checker — Automated Web Application Security Scanner

![Node.js](https://img.shields.io/badge/Node.js-18+-339933?logo=node.js&logoColor=white)
![React](https://img.shields.io/badge/React-18-61dafb?logo=react&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-blue)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red)

A full-stack web security scanner that automates detection of common OWASP Top 10 vulnerabilities. Built with a **Node.js/Express** backend and a **React** frontend featuring a cyberpunk-styled live terminal output.

> ⚠️ **Legal Notice:** Only scan web applications you own or have **explicit written permission** to test. Unauthorized scanning may violate local laws (CFAA, Computer Misuse Act, etc.).

---

## 📸 Features

- 🔍 **XSS Detection** — Reflected Cross-Site Scripting payload injection (OWASP A03)
- 💉 **SQL Injection** — Error-based SQLi detection via error string analysis (OWASP A03)
- 🔐 **CSRF Analysis** — POST form CSRF token presence check (OWASP A01)
- 🔒 **Security Headers** — CSP, HSTS, X-Frame-Options, X-Content-Type-Options audit (OWASP A05)
- 📂 **Sensitive File Exposure** — `.env`, `.git/config`, `wp-config.php`, etc. (OWASP A06)
- 📁 **Directory Listing** — Detects open directory indices (OWASP A01)
- 📊 **Risk Scoring** — Weighted 0–100 risk score with severity verdict
- ⚡ **Async Polling** — Real-time terminal-style live output as scan progresses
- 📋 **Remediation Roadmap** — Actionable fixes for each vulnerability class

---

## 🏗️ Architecture

```
owasp-scanner/
├── backend/                 # Node.js / Express API
│   ├── src/
│   │   ├── server.js        # REST API, scan lifecycle management
│   │   └── scanner.js       # Core scanning engine (XSS, SQLi, CSRF, headers…)
│   └── package.json
│
├── frontend/                # React SPA
│   ├── src/
│   │   ├── App.js           # Main UI component (scan form, results, terminal)
│   │   ├── App.css          # Cyberpunk theme
│   │   ├── index.js
│   │   └── index.css        # Global styles + scanline overlay
│   └── package.json
│
├── docker-compose.yml       # One-command full-stack startup
└── README.md
```

---

## 🚀 Quick Start

### Prerequisites
- Node.js 18+
- npm 9+

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/owasp-checker.git
cd owasp-checker
```

### 2. Start the backend
```bash
cd backend
npm install
npm start
# API running at http://localhost:5000
```

### 3. Start the frontend
```bash
cd frontend
npm install
npm start
# UI running at http://localhost:3000
```

### 4. (Optional) Docker Compose
```bash
docker-compose up --build
```

---

## 🌐 API Reference

### `POST /api/scan`
Initiate a new scan.

**Request body:**
```json
{ "url": "http://testphp.vulnweb.com" }
```

**Response:**
```json
{ "scanId": "uuid-v4", "status": "running" }
```

---

### `GET /api/scan/:scanId`
Poll scan status and stream results.

**Response:**
```json
{
  "scanId": "...",
  "url": "http://testphp.vulnweb.com",
  "status": "completed",
  "startedAt": "2024-01-01T00:00:00Z",
  "completedAt": "2024-01-01T00:01:30Z",
  "score": 45,
  "verdict": "HIGH RISK",
  "results": [
    {
      "endpoint": "/login.php",
      "test": "A03 – SQL Injection",
      "severity": "CRITICAL",
      "vulnerable": true,
      "detail": "SQL error string found in response"
    }
  ]
}
```

---

### `GET /api/health`
Health check endpoint.

---

## 🔬 Test Target

A safe, legal test target is [http://testphp.vulnweb.com](http://testphp.vulnweb.com) — a deliberately vulnerable PHP site provided by Acunetix for educational testing.

---

## 🧪 Vulnerability Checks

| Check | OWASP Category | Severity | Method |
|-------|---------------|----------|--------|
| Reflected XSS | A03 Injection | CRITICAL | Payload injection + regex match on response |
| SQL Injection | A03 Injection | CRITICAL | Error-string leak detection |
| CSRF Token | A01 Broken Access Control | HIGH | POST form inspection via Cheerio |
| Security Headers | A05 Misconfiguration | MEDIUM | Response header audit |
| Sensitive File Exposure | A06 Vulnerable Components | HIGH | Direct file access probing |
| Directory Listing | A01 Broken Access Control | MEDIUM | Response body pattern match |

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Node.js, Express.js |
| HTTP Client | Axios |
| HTML Parser | Cheerio |
| Frontend | React 18 |
| Fonts | Share Tech Mono, Exo 2 (Google Fonts) |
| Deployment | Docker / docker-compose |

---

## 📈 Roadmap

- [ ] PDF/CSV report export
- [ ] Authentication bypass tests (default credentials)
- [ ] Open redirect detection
- [ ] SSL/TLS configuration audit
- [ ] Rate-limit and brute-force protection checks
- [ ] Persistent scan history (SQLite)

---

##License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

Built by Sravanthi N — originally ported from a Java CLI scanner to a full-stack web application.

Connect: [LinkedIn](https://linkedin.com/in/sravanthi-nidugurty-00711a2a1) | [GitHub](https://github.com/Sravanthi-08N)
