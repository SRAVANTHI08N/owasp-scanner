const express = require("express");
const cors = require("cors");
const { v4: uuidv4 } = require("uuid");
const scanner = require("./scanner");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// In-memory scan result store
const scanResults = new Map();

/**
 * POST /api/scan
 * Body: { url: string }
 * Initiates a new scan and returns a scanId
 */
app.post("/api/scan", async (req, res) => {
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: "URL is required" });
  }

  // Basic URL validation
  try {
    new URL(url);
  } catch {
    return res.status(400).json({ error: "Invalid URL format" });
  }

  const scanId = uuidv4();
  const scanEntry = {
    scanId,
    url,
    status: "running",
    startedAt: new Date().toISOString(),
    completedAt: null,
    results: [],
    score: 0,
    verdict: null,
  };

  scanResults.set(scanId, scanEntry);

  // Run scan asynchronously
  scanner
    .runScan(url, (event) => {
      const entry = scanResults.get(scanId);
      if (entry) {
        entry.results.push(event);
        scanResults.set(scanId, entry);
      }
    })
    .then(({ score, verdict }) => {
      const entry = scanResults.get(scanId);
      if (entry) {
        entry.status = "completed";
        entry.completedAt = new Date().toISOString();
        entry.score = score;
        entry.verdict = verdict;
        scanResults.set(scanId, entry);
      }
    })
    .catch((err) => {
      const entry = scanResults.get(scanId);
      if (entry) {
        entry.status = "error";
        entry.error = err.message;
        scanResults.set(scanId, entry);
      }
    });

  res.json({ scanId, status: "running" });
});

/**
 * GET /api/scan/:scanId
 * Returns current scan status and results
 */
app.get("/api/scan/:scanId", (req, res) => {
  const { scanId } = req.params;
  const entry = scanResults.get(scanId);

  if (!entry) {
    return res.status(404).json({ error: "Scan not found" });
  }

  res.json(entry);
});

/**
 * GET /api/health
 */
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", uptime: process.uptime() });
});

app.listen(PORT, () => {
  console.log(`OWASP Checker API running on http://localhost:${PORT}`);
});
