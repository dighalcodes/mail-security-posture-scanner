# SecureMailScope

Email Security Posture Scanner (SPF, DMARC, DKIM, MX + STARTTLS) & PDF Audit Reporter.

---

## Project Structure

```text
SIH 26 159/
├── backend/                  # FastAPI backend (securemailscope-api)
│   ├── app/
│   │   ├── checks/           # SPF, DMARC, DKIM, MX+STARTTLS checks
│   │   ├── main.py           # FastAPI entrypoint, endpoints & CORS
│   │   ├── models.py         # Pydantic request & response schemas
│   │   ├── pdf_report.py     # ReportLab PDF generator
│   │   ├── resolver.py       # dnspython resolver configuration
│   │   └── scoring.py        # 0-100 scoring & templated recommendations
│   ├── tests/                # Test suite
│   ├── requirements.txt      # Python dependencies
│   └── README.md             # Backend documentation & curl examples
│
└── frontend/                 # Frontend web application (to be added)
```

---

## Quickstart: Running the Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

- **API Base URL**: `http://localhost:8000`
- **Swagger Documentation**: `http://localhost:8000/docs`
- **CORS**: Configured for `http://localhost:3000` to support frontend development.

---

## Frontend Integration Endpoints

### 1. Scan Domain
- **Endpoint**: `POST http://localhost:8000/api/scan`
- **Headers**: `Content-Type: application/json`
- **Body**:
  ```json
  {
    "domain": "google.com"
  }
  ```
- **Response**:
  ```json
  {
    "domain": "google.com",
    "score": 90,
    "checks": [
      {
        "name": "SPF",
        "status": "pass",
        "details": { ... },
        "recommendation": null
      },
      ...
    ],
    "scanned_at": "2026-09-12 02:08:00 UTC"
  }
  ```

### 2. Download PDF Audit Report
- **Endpoint**: `POST http://localhost:8000/api/scan/pdf`
- **Headers**: `Content-Type: application/json`
- **Body**:
  ```json
  {
    "domain": "google.com"
  }
  ```
- **Response**: Binary PDF file (`Content-Type: application/pdf`).
