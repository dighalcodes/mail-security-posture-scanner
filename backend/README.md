# securemailscope-api

FastAPI backend for **SecureMailScope**, an email security posture analyzer built for a 1-day hackathon MVP. It inspects SPF, DMARC, DKIM, and MX + STARTTLS capabilities using `dnspython` without relying on any paid external APIs, computes a 0–100 security score with deterministic mitigation recommendations, and exports audit reports as clean PDFs via `reportlab`.

---

## Features

- **SPF Verification (`RFC 7208`)**:
  - Checks for `v=spf1` on the root domain.
  - Flags missing records, duplicate records, overly permissive policies (`+all` / bare `all`), and checks the RFC 10-lookup limit.
- **DMARC Verification (`RFC 7489`)**:
  - Queries `_dmarc.<domain>`.
  - Checks policy (`p=none`, `quarantine`, `reject`), percentage (`pct`), and reporting tags (`rua`, `ruf`).
  - Flags monitoring-only mode (`p=none`) and missing records.
- **DKIM Discovery**:
  - Heuristically queries common selector records (`google`, `selector1`, `selector2`, `default`, `k1`, `dkim`, etc.) at `<selector>._domainkey.<domain>`.
  - Honest best-effort reporting when selectors aren't found.
- **MX Routing & Opportunistic STARTTLS (`RFC 5321`, `RFC 3207`)**:
  - Queries priority-sorted MX records and handles RFC 7505 Null MX records.
  - Connects to port 25 of the primary mail exchange, performs `EHLO`, and validates `STARTTLS` capability.
  - Graceful fallback for environments where outbound port 25 is restricted/blocked by ISP or cloud firewalls.
- **Scoring Engine**:
  - Weighted: SPF (25%), DMARC (30%), DKIM (20%), MX/STARTTLS (25%).
  - Fast, deterministic plain-English mitigation recommendations.
- **PDF Report Generator**:
  - Generates downloadable PDF audit reports with a visual score bar, check status badges (`[ PASS ]`, `[ WARN ]`, `[ FAIL ]`), and mitigation action items.

---

## Quickstart

### 1. Installation

```bash
# Ensure Python 3.11+ is installed
pip install -r requirements.txt
```

### 2. Start Development Server

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The API will be live at:
- **API Base**: `http://localhost:8000`
- **Interactive Swagger Docs**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`

---

## Sample curl Commands

### 1. Scan a strong domain (`google.com`)
```bash
curl -s -X POST "http://localhost:8000/api/scan" \
     -H "Content-Type: application/json" \
     -d '{"domain": "google.com"}'
```

### 2. Scan a domain with partial/weak configuration
```bash
curl -s -X POST "http://localhost:8000/api/scan" \
     -H "Content-Type: application/json" \
     -d '{"domain": "example.com"}'
```

### 3. Generate & download a PDF Audit Report
```bash
curl -X POST "http://localhost:8000/api/scan/pdf" \
     -H "Content-Type: application/json" \
     -d '{"domain": "google.com"}' \
     --output google_audit_report.pdf
```

---

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Service status and endpoint directory |
| `GET` | `/health` | Healthcheck returning `{ "status": "ok" }` |
| `POST` | `/api/scan` | Analyzes domain posture and returns JSON score & checks |
| `POST` | `/api/scan/pdf` | Returns downloadable binary PDF audit report |

---

## Verification & Tests

Run the included verification test suite:

```bash
python tests/test_api.py
```
