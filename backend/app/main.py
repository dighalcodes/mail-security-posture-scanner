from datetime import datetime, timezone
import dns.resolver
import dns.exception
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse

from app.models import ScanRequest, ScanResponse, CheckResult, CheckStatus
from app.resolver import get_dns_resolver
from app.checks.spf import check_spf
from app.checks.dmarc import check_dmarc
from app.checks.dkim import check_dkim
from app.checks.mx_starttls import check_mx_starttls
from app.scoring import calculate_overall_score
from app.pdf_report import generate_pdf_report

app = FastAPI(
    title="securemailscope-api",
    description="Email Security Posture Scanner (SPF, DMARC, DKIM, MX + STARTTLS) with PDF Reporting",
    version="1.0.0"
)

# Enable CORS for localhost:3000 and local frontend dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "localhost:3000",
        "*"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """
    Global exception fallback to prevent raw 500 crashes and return structured JSON errors.
    """
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "message": "An unexpected error occurred while processing the request.",
            "detail": str(exc)
        }
    )


def verify_domain_resolvable(domain: str, timeout: float = 2.0) -> bool:
    """
    Verifies that the domain exists in DNS by checking SOA/NS/A records.
    Raises HTTPException(400) if domain definitely does not exist (NXDOMAIN).
    """
    resolver = get_dns_resolver(timeout=timeout)

    try:
        # Check SOA or NS to see if domain zone exists
        try:
            resolver.resolve(domain, "SOA")
            return True
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            pass

        try:
            resolver.resolve(domain, "NS")
            return True
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            pass

        try:
            resolver.resolve(domain, "A")
            return True
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            pass

        try:
            resolver.resolve(domain, "MX")
            return True
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            pass

        return True

    except dns.resolver.NXDOMAIN:
        raise HTTPException(
            status_code=400,
            detail=f"Domain '{domain}' does not exist or could not be resolved (NXDOMAIN)."
        )
    except dns.exception.Timeout:
        # If timeout happens during validation, don't block completely; let checks attempt
        return True
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Unable to resolve domain '{domain}': {str(e)}"
        )


def execute_security_scan(domain: str) -> tuple[int, list[CheckResult], list[str], str]:
    """
    Orchestrates all individual checks with defensive exception handling per check.
    Guarantees that one failing check does not crash the entire scan.
    """
    checks: list[CheckResult] = []

    # 1. SPF Check
    try:
        checks.append(check_spf(domain))
    except Exception as e:
        checks.append(CheckResult(
            name="SPF",
            status=CheckStatus.UNKNOWN,
            details={"error": str(e), "message": "Unexpected error during SPF check."},
            recommendation=f"Check DNS configuration for SPF records at {domain}."
        ))

    # 2. DMARC Check
    try:
        checks.append(check_dmarc(domain))
    except Exception as e:
        checks.append(CheckResult(
            name="DMARC",
            status=CheckStatus.UNKNOWN,
            details={"error": str(e), "message": "Unexpected error during DMARC check."},
            recommendation=f"Check DNS configuration for DMARC records at _dmarc.{domain}."
        ))

    # 3. DKIM Check
    try:
        checks.append(check_dkim(domain))
    except Exception as e:
        checks.append(CheckResult(
            name="DKIM",
            status=CheckStatus.UNKNOWN,
            details={"error": str(e), "message": "Unexpected error during DKIM check."},
            recommendation=f"Verify DKIM records for {domain}."
        ))

    # 4. MX & STARTTLS Check
    try:
        checks.append(check_mx_starttls(domain))
    except Exception as e:
        checks.append(CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.UNKNOWN,
            details={"error": str(e), "message": "Unexpected error during MX/STARTTLS check."},
            recommendation=f"Verify mail exchange server availability for {domain}."
        ))

    # Compute overall score and compiled recommendations
    score, recommendations = calculate_overall_score(checks, domain)
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return score, checks, recommendations, scanned_at


@app.get("/")
def root():
    return {
        "service": "securemailscope-api",
        "status": "healthy",
        "endpoints": {
            "scan": "POST /api/scan",
            "pdf_report": "POST /api/scan/pdf",
            "health": "GET /health"
        }
    }


@app.get("/health")
def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/api/scan", response_model=ScanResponse)
def scan_domain(payload: ScanRequest):
    """
    Scans domain for SPF, DMARC, DKIM, MX & STARTTLS security posture.
    Returns score (0-100), individual check findings, and mitigation recommendations.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, _, scanned_at = execute_security_scan(domain)

    return ScanResponse(
        domain=domain,
        score=score,
        checks=checks,
        scanned_at=scanned_at
    )


@app.post("/api/scan/pdf")
def scan_domain_pdf(payload: ScanRequest):
    """
    Scans domain and returns a clean, professionally formatted downloadable PDF report.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, recommendations, scanned_at = execute_security_scan(domain)

    pdf_buffer = generate_pdf_report(
        domain=domain,
        score=score,
        checks=checks,
        recommendations=recommendations,
        scanned_at=scanned_at
    )

    filename = f"securemailscope_audit_{domain.replace('.', '_')}.pdf"

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"'
        }
    )
