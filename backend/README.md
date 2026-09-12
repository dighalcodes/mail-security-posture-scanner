# securemailscope-api

FastAPI backend for **SecureMailScope**, an email security posture analyzer built for a 1-day hackathon MVP. It inspects SPF, DMARC, DKIM, and MX + STARTTLS capabilities using `dnspython` without relying on any paid external APIs, performs active SMTP/IMAP/POP3 TLS probes, analyzes uploaded PCAP files, computes security and risk scores, and exports JSON, HTML, and PDF reports.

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
  - Connects to primary mail exchange, performs `EHLO`, negotiates `STARTTLS`, and completes a full TLS handshake.
  - Graceful fallback for environments where outbound port 25 is restricted/blocked by ISP or cloud firewalls.
- **Deep Cryptographic & Protocol Engine (SIH 26 159)**:
  - Multi-protocol active TLS inspection across **SMTP** (25, 465, 587), **IMAP** (143, 993), and **POP3** (110, 995).
  - Negotiated TLS protocol version detection (`TLSv1.3`, `TLSv1.2`, and flags deprecated `TLSv1.0`/`TLSv1.1`/`SSLv3`).
  - Active cipher suite analysis, key exchange classification (`ECDHE`, `DHE`, static `RSA`), and **Perfect Forward Secrecy (PFS)** verification.
  - Identification of weak cryptographic algorithms (`RC4`, `3DES`, `DES`, `EXPORT`, `NULL`, `MD5`, `SHA-1`, CBC padding risks).
  - Full **X.509 Certificate extraction & audit**: parses validity dates, days to expiry, self-signed detection, public key algorithm & bit length (RSA < 2048, ECC < 256), signature hash algorithm, and SAN matching.
  - Generates **Prioritized Security Findings** ranked by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
- **Scoring Engine**:
  - Blended: DNS Authentication (60%) + Cryptographic Posture (40%), outputting 0–100 security score and letter grade (A+ to F).
  - Plain-English deterministic mitigation recommendations.
- **PDF Report Generator**:
  - Generates downloadable PDF audit reports with a visual score bar, check status badges (`[ PASS ]`, `[ WARN ]`, `[ FAIL ]`), and mitigation action items.

## Passive PCAP scope

The PCAP endpoint provides best-effort passive analysis of TCP flows:

- Groups packets into bidirectional TCP flows.
- Identifies SMTP, IMAP, POP3, and implicit TLS traffic using ports and payload signatures.
- Detects plaintext STARTTLS/STLS negotiation and TLS record traffic.
- Parses common TLS ClientHello, ServerHello, and Certificate handshake messages.
- Extracts the leaf X.509 certificate, negotiated TLS version, selected cipher suite, and cryptographic findings.
- Reports cleartext sessions and possible STARTTLS stripping/fallback behavior.

The current PCAP implementation is intentionally an MVP. It does not yet perform sequence-number-accurate TCP reassembly, retransmission/overlap handling, complete certificate-chain trust validation, revocation checking, or full TLS 1.3 key-share analysis. PCAP results are currently returned as JSON; HTML/PDF exports are generated for active domain scans.

## AI and anomaly-analysis scope

The backend includes:

- A deterministic weighted cryptographic risk model that combines DNS, TLS, cipher, certificate, and protocol features.
- An `IsolationForest`-based TLS anomaly detector with additional heuristic indicators for deprecated TLS, self-signed certificates, and missing STARTTLS.
- Severity-ranked security findings and mitigation recommendations.

These models are baseline/hackathon implementations rather than models trained on a production mail-traffic dataset. AI scoring is currently connected to active domain scans; uploaded PCAP streams expose forensic findings but are not yet passed through the AI pipeline.

## Report and dashboard scope

Available report endpoints are:

- JSON responses from `/api/scan`, `/api/scan/forensic`, and `/api/scan/pcap`.
- Standalone HTML reports from `/api/scan/html`.
- Downloadable PDF audit reports from `/api/scan/pdf`.

The backend does not itself provide an interactive visualization dashboard or live monitoring/WebSocket service. A frontend can consume the JSON endpoints to build those views.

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

### 3. Direct Active Cryptographic Probe

```bash
curl -s -X POST "http://localhost:8000/api/crypto/probe" \
     -H "Content-Type: application/json" \
     -d '{"host": "smtp.gmail.com", "port": 587, "protocol": "smtp", "use_starttls": true}'
```

### 4. Upload & Analyze Network Packet Capture (PCAP)

```bash
curl -X POST "http://localhost:8000/api/scan/pcap" \
     -F "file=@capture.pcap"
```

### 5. Generate & View Executive HTML Forensic Report

```bash
curl -X POST "http://localhost:8000/api/scan/html" \
     -H "Content-Type: application/json" \
     -d '{"domain": "google.com"}' \
     --output google_forensic_report.html
```

### 6. Export Full Forensic Telemetry (JSON)

```bash
curl -s -X POST "http://localhost:8000/api/scan/forensic" \
     -H "Content-Type: application/json" \
     -d '{"domain": "google.com"}'
```

### 7. Generate & Download PDF Audit Report

```bash
curl -X POST "http://localhost:8000/api/scan/pdf" \
     -H "Content-Type: application/json" \
     -d '{"domain": "google.com"}' \
     --output google_audit_report.pdf
```

---

## API Endpoints

| Method | Path                 | Description                                                                        |
| ------ | -------------------- | ---------------------------------------------------------------------------------- |
| `GET`  | `/`                  | Service status and endpoint directory                                              |
| `GET`  | `/health`            | Healthcheck returning `{ "status": "ok" }`                                         |
| `POST` | `/api/scan`          | Comprehensive domain security posture scan (DNS + TLS/Crypto + AI Risk + Findings) |
| `POST` | `/api/crypto/probe`  | Direct active TLS handshake & X.509 certificate audit for any mail host/port       |
| `POST` | `/api/scan/pcap`     | Uploads `.pcap`/`.pcapng` for TCP stream reconstruction & passive TLS audit        |
| `POST` | `/api/scan/html`     | Returns executive standalone HTML forensic audit report                            |
| `POST` | `/api/scan/forensic` | Returns full raw cryptographic & forensic telemetry JSON                           |
| `POST` | `/api/scan/pdf`      | Returns downloadable binary PDF audit report                                       |

---

## Verification & Tests

Run the complete test suites:

```bash
# 1. Cryptographic & TLS unit test suite
python tests/test_crypto.py

# 2. PCAP TCP stream reconstruction test suite
python tests/test_pcap.py

# 3. AI risk scoring, anomaly detection & HTML report test suite
python tests/test_ai_and_reports.py

# 4. End-to-end API regression test suite
python tests/test_api.py
```

## For running the app

1. Open your terminal and navigate to the backend folder
   In PowerShell or Command Prompt:

```powershell
cd "d:\codes\SIH 26 159\backend"
(Or if you are already in the project root: cd backend)
```

2. (Optional) Install dependencies if needed

```powershell
pip install -r requirements.txt
```

3. Start the server
   Run the following command:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

OR

Change the port flag to an unused port like 8001 or 8080:

```PowerShell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

What the flags mean:

app.main:app: Points to the FastAPI instance (app) inside

app/main.py
.
--reload: Automatically restarts the server whenever you edit and save backend code.
--port 8000: Runs on port 8000. 4. Access the API
Once running, you can open:

Interactive Swagger Documentation: http://127.0.0.1:8000/docs
ReDoc: http://127.0.0.1:8000/redoc
Health check: http://127.0.0.1:8000/health
Press Ctrl + C in your terminal whenever you want to stop the server.
