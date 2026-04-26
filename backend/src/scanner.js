const axios = require("axios");
const cheerio = require("cheerio");

// ─── Regex Patterns ────────────────────────────────────────────────────────────
const XSS_PATTERN =
  /(<script|alert\(|javascript:|on\w+=)/i;

const SQLI_PATTERN =
  /(syntax\s*error|mysql_fetch|ora-\d+|postgresql|you have an error in your sql|unclosed quotation|quoted string not properly terminated)/i;

const SENSITIVE_FILES = [
  "/.env",
  "/config.php",
  "/.git/config",
  "/wp-config.php",
  "/web.config",
  "/backup.sql",
  "/.htaccess",
];

const ENDPOINTS = ["/", "/login", "/login.php", "/search", "/search.php", "/admin", "/user"];

// ─── HTTP Helper ───────────────────────────────────────────────────────────────
async function fetchUrl(url, params = "") {
  try {
    const resp = await axios.get(url + params, {
      timeout: 8000,
      maxRedirects: 3,
      validateStatus: () => true, // accept any status
      headers: {
        "User-Agent": "OWASP-Checker/1.0 (Security Scanner; Educational)",
      },
    });
    return { status: resp.status, body: resp.data?.toString() ?? "", headers: resp.headers };
  } catch {
    return null;
  }
}

// ─── Individual Tests ──────────────────────────────────────────────────────────

/** A1/A3 – XSS */
async function testXSS(url) {
  const payload = "?q=<script>alert('XSS')</script>&search=<img src=x onerror=alert(1)>";
  const resp = await fetchUrl(url, payload);
  if (!resp) return { vulnerable: false, detail: "Unreachable" };
  const reflected = XSS_PATTERN.test(resp.body);
  return {
    vulnerable: reflected,
    detail: reflected
      ? "Reflected XSS payload found in response body"
      : "No reflected XSS detected",
    statusCode: resp.status,
  };
}

/** A1/A3 – SQL Injection */
async function testSQLi(url) {
  const payload = "?id=1' OR '1'='1&user=admin'--";
  const resp = await fetchUrl(url, payload);
  if (!resp) return { vulnerable: false, detail: "Unreachable" };
  const errorLeak = SQLI_PATTERN.test(resp.body);
  return {
    vulnerable: errorLeak,
    detail: errorLeak
      ? "SQL error string found in response — error-based SQLi possible"
      : "No SQL error strings detected",
    statusCode: resp.status,
  };
}

/** A5 – CSRF (missing CSRF token on POST forms) */
async function testCSRF(url) {
  const resp = await fetchUrl(url);
  if (!resp) return { vulnerable: true, detail: "Could not reach page to inspect forms" };
  const $ = cheerio.load(resp.body);
  const forms = $("form");
  if (forms.length === 0) return { vulnerable: false, detail: "No forms found on page" };

  let missing = 0;
  forms.each((_, form) => {
    const method = ($(form).attr("method") || "GET").toUpperCase();
    if (method !== "POST") return;
    const hasToken =
      $(form).find('input[name*="csrf"]').length > 0 ||
      $(form).find('input[name*="token"]').length > 0 ||
      $(form).find('input[name*="_token"]').length > 0;
    if (!hasToken) missing++;
  });

  return {
    vulnerable: missing > 0,
    detail:
      missing > 0
        ? `${missing} POST form(s) missing CSRF token`
        : "All POST forms appear to have CSRF tokens",
  };
}

/** A5 – Security Headers */
async function testSecurityHeaders(url) {
  const resp = await fetchUrl(url);
  if (!resp) return { vulnerable: true, detail: "Could not fetch headers" };

  const required = [
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
  ];
  const missing = required.filter((h) => !resp.headers[h]);

  return {
    vulnerable: missing.length > 0,
    detail:
      missing.length > 0
        ? `Missing headers: ${missing.join(", ")}`
        : "All key security headers present",
    missing,
  };
}

/** A6 – Sensitive file exposure */
async function testSensitiveFiles(baseUrl) {
  const exposed = [];
  for (const file of SENSITIVE_FILES) {
    const resp = await fetchUrl(baseUrl + file);
    if (resp && resp.status === 200 && resp.body.length > 0) {
      exposed.push(file);
    }
  }
  return {
    vulnerable: exposed.length > 0,
    detail:
      exposed.length > 0
        ? `Sensitive files accessible: ${exposed.join(", ")}`
        : "No common sensitive files exposed",
    exposed,
  };
}

/** A7 – Directory listing / broken access control */
async function testDirectoryListing(baseUrl) {
  const dirs = ["/uploads", "/backup", "/logs", "/tmp", "/.git"];
  const open = [];
  for (const dir of dirs) {
    const resp = await fetchUrl(baseUrl + dir);
    if (
      resp &&
      resp.status === 200 &&
      /(index of|directory listing)/i.test(resp.body)
    ) {
      open.push(dir);
    }
  }
  return {
    vulnerable: open.length > 0,
    detail:
      open.length > 0
        ? `Directory listing enabled: ${open.join(", ")}`
        : "No open directory listings found",
  };
}

// ─── Scoring ───────────────────────────────────────────────────────────────────
const TEST_WEIGHTS = {
  XSS: { label: "A03 – Cross-Site Scripting (XSS)", severity: "CRITICAL", weight: 20 },
  SQLi: { label: "A03 – SQL Injection", severity: "CRITICAL", weight: 20 },
  CSRF: { label: "A01 – CSRF / Broken Access Control", severity: "HIGH", weight: 15 },
  Headers: { label: "A05 – Security Misconfiguration (Headers)", severity: "MEDIUM", weight: 10 },
  SensitiveFiles: { label: "A06 – Sensitive Data Exposure", severity: "HIGH", weight: 15 },
  DirectoryListing: { label: "A01 – Broken Access Control (Dir Listing)", severity: "MEDIUM", weight: 10 },
};

// ─── Main Runner ───────────────────────────────────────────────────────────────
async function runScan(baseUrl, onEvent) {
  let riskScore = 0;
  const allEvents = [];

  // Security Headers & Sensitive Files – once for the root
  const testsOnRoot = [
    { key: "Headers", fn: () => testSecurityHeaders(baseUrl) },
    { key: "SensitiveFiles", fn: () => testSensitiveFiles(baseUrl) },
    { key: "DirectoryListing", fn: () => testDirectoryListing(baseUrl) },
  ];

  for (const { key, fn } of testsOnRoot) {
    const meta = TEST_WEIGHTS[key];
    const result = await fn();
    const event = {
      endpoint: baseUrl,
      test: meta.label,
      severity: meta.severity,
      vulnerable: result.vulnerable,
      detail: result.detail,
    };
    if (result.vulnerable) riskScore += meta.weight;
    onEvent(event);
    allEvents.push(event);
  }

  // Per-endpoint tests
  for (const endpoint of ENDPOINTS) {
    const url = baseUrl + endpoint;

    const perEndpointTests = [
      { key: "XSS", fn: () => testXSS(url) },
      { key: "SQLi", fn: () => testSQLi(url) },
      { key: "CSRF", fn: () => testCSRF(url) },
    ];

    for (const { key, fn } of perEndpointTests) {
      const meta = TEST_WEIGHTS[key];
      const result = await fn();
      const event = {
        endpoint,
        test: meta.label,
        severity: meta.severity,
        vulnerable: result.vulnerable,
        detail: result.detail,
      };
      if (result.vulnerable) riskScore += meta.weight;
      onEvent(event);
      allEvents.push(event);
    }
  }

  const clampedScore = Math.min(riskScore, 100);
  const verdict =
    clampedScore >= 60
      ? "CRITICAL"
      : clampedScore >= 30
      ? "HIGH RISK"
      : clampedScore >= 10
      ? "MODERATE"
      : "LOW RISK";

  return { score: clampedScore, verdict, events: allEvents };
}

module.exports = { runScan };
