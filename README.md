# BITA — Browser Isolation & Threat Analyzer

BITA is a Flask web app that inspects untrusted URLs inside a **remote, server-side isolated browser** via [Browserless.io](https://browserless.io). Your device never touches the target site — you only receive a safe screenshot, metadata, redirect chain, threat signals, and a risk score.

## Features

- Remote browser isolation via Browserless.io (no local Chromium or Playwright)
- Full-page Base64 PNG screenshot + redirect chain + DOM signal inspection
- 500,000-domain Bloom-filter allowlist (`intel/safe_domains_10m.txt`)
- Heuristic 0–100 risk scoring with 15 granular verdicts
- Built-in NSFW/adult content blocking and localhost/SSRF input validation
- Vercel-ready serverless deployment

---

## Project Flow

```text
User submits URL (POST /analyze)
        │
        ▼
URL validation (app.py) — normalizes scheme, blocks localhost/invalid URLs
        │
        ▼
Remote Sandbox (analyzer/sandbox.py) — single HTTPS POST to Browserless /function
        │
        ▼
NSFW filter (app.py) — blocks adult content before any result/screenshot returns
        │
        ▼
Behavior & Safe-Index check (analyzer/behavior.py + analyzer/safe_lookup.py)
        │
        ▼
Risk Scoring (analyzer/scorer.py) — 0–100 score + 15-tier verdict
        │
        ▼
JSON response → Frontend renders screenshot, signals & verdict
```

---

## How Browserless.io Is Used

`analyzer/sandbox.py` makes a **single HTTPS `POST` request** to Browserless.io's `/function` REST endpoint (with `launch={"acceptInsecureCerts": true}`):

- No local Chromium binary or Playwright/Node driver is installed or spawned, keeping the app lightweight and compatible with **Vercel serverless functions**.
- Inside the remote Browserless session, Puppeteer navigates to the target URL, tracks `framenavigated` redirects, extracts page title/status/DOM metrics (forms, password/email inputs, external scripts, text excerpt), and captures a full-page Base64 PNG screenshot.
- Everything is returned in one JSON response, so no screenshots are written to disk.

---

## Setup & Deployment

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `BROWSERLESS_TOKEN` or `BROWSERLESS_API_KEY` | Yes | Browserless.io API token |
| `BROWSERLESS_BASE_URL` | No | Optional endpoint override (default: `https://production-sfo.browserless.io`) |

### Local Development

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:BROWSERLESS_TOKEN = "your_token_here"
python app.py
```

### Vercel

`vercel.json` routes all requests to `app.py` via `@vercel/python`. Set `BROWSERLESS_TOKEN` (or `BROWSERLESS_API_KEY`) in your Vercel project environment variables.

---

## API

### `POST /analyze`

Request:
```json
{ "url": "https://example.com" }
```

Response (`200`):
```json
{
  "ok": true,
  "final_url": "https://example.com/",
  "title": "Example Domain",
  "status_code": 200,
  "screenshot_path": "data:image/png;base64,...",
  "redirect_count": 0,
  "reasons": [],
  "risk_score": 2,
  "verdict": "Clean"
}
```

Errors: `400` (invalid/blocked/NSFW URL), `502` (Browserless timeout or failure), `500` (server error).

---

## Risk Scoring & Verdicts

`analyzer/behavior.py` flags signals (redirects, password/auth forms, suspicious keywords, external scripts, raw IP hosts, long URLs, non-HTTPS) and checks the final host against `intel/safe_domains_10m.txt` (500,000 top domains indexed via Bloom filter).

`analyzer/scorer.py` computes a `0–100` score and maps it to 15 verdicts:

| Score | Verdict |
|---|---|
| Safe-index match, no major flags, `< 20` | `Trusted` |
| `0 – 6` | `Clean` |
| `7 – 13` | `Very Low Risk` |
| `14 – 20` | `Low Risk` |
| `21 – 27` | `Guarded` |
| `28 – 34` | `Moderate` |
| `35 – 41` | `Elevated` |
| `42 – 48` | `Suspicious` |
| `49 – 55` | `Concerning` |
| `56 – 62` | `Harmful` |
| `63 – 69` | `High Risk` |
| `70 – 76` | `Very High Risk` |
| `77 – 83` | `Dangerous` |
| `84 – 89` | `Critical` |
| `90 – 100` | `Malicious` |

---

## Project Layout

```text
rbi-threat-analyzer/
├── app.py                     Flask routes, URL validation, NSFW filter
├── requirements.txt           Flask, requests
├── vercel.json                Vercel Python serverless config
├── analyzer/
│   ├── sandbox.py             Browserless.io /function REST integration
│   ├── behavior.py            Behavior signal detection
│   ├── safe_lookup.py         Bloom-filter safe-domain index
│   └── scorer.py              Risk score and 15-tier verdict logic
├── intel/
│   └── safe_domains_10m.txt   500k top domains allowlist
├── templates/                 HTML pages (index, faq, privacy, terms)
└── static/                    Frontend JS & CSS
```

---

## Disclaimer & License

BITA is a triage and educational aid, not an antivirus or malware sandbox. Do not rely on a single score for security decisions.

Developed by **Rishi Savla**. No license file is currently included in this repository.
