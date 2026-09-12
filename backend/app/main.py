from datetime import datetime, timezone
from typing import Tuple, List, Optional
import dns.resolver
import dns.exception
from fastapi import FastAPI, HTTPException, Request, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse, HTMLResponse

from app.models import (
    ScanRequest,
    ScanResponse,
    CheckResult,
    CheckStatus,
    CryptoProbeRequest,
    ProtocolAuditResult,
    CryptographicPosture,
    SecurityFinding,
    FindingSeverity,
    AiRiskScore,
    TlsAnomalyDetectionResult,
    PcapAnalysisResponse
)
from app.resolver import get_dns_resolver
from app.checks.spf import check_spf
from app.checks.dmarc import check_dmarc
from app.checks.dkim import check_dkim
from app.checks.mx_starttls import check_mx_starttls
from app.crypto.tls_probe import probe_protocol_tls
from app.crypto.mail_discovery import evaluate_domain_crypto_posture
from app.ai.risk_scorer import compute_ai_cryptographic_risk
from app.ai.anomaly_detector import get_anomaly_detector
from app.reports.html_report import generate_html_forensic_report
from app.pcap.stream_reconstructor import analyze_pcap_data
from app.scoring import calculate_overall_score
from app.pdf_report import generate_pdf_report

app = FastAPI(
    title="securemailscope-api",
    description="Email Security & Cryptographic Posture Scanner (SPF, DMARC, DKIM, MX, STARTTLS, TLS/Ciphers, X.509, AI Risk & Anomaly, PCAP Reassembly, HTML/PDF Reports)",
    version="3.0.0"
)

# Enable CORS for frontend clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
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


# def verify_domain_resolvable(domain: str, timeout: float = 3.0) -> bool:
#     """
#     Verifies domain reachability with fallbacks to public DNS resolvers.
#     Prevents local network/ISP timeouts from blocking scans.
#     """
#     resolver = get_dns_resolver(timeout=timeout)
    
#     # Configure public DNS fallback servers (Google / Cloudflare)
#     resolver.nameservers = ['8.8.8.8', '1.1.1.1', '8.8.4.4']

#     try:
#         # Check primary DNS record types
#         for record_type in ["SOA", "NS", "A", "MX"]:
#             try:
#                 resolver.resolve(domain, record_type)
#                 return True
#             except (dns.resolver.NoAnswer, dns.exception.Timeout):
#                 continue

#         return True

#     except dns.resolver.NXDOMAIN:
#         raise HTTPException(
#             status_code=400,
#             detail=f"Domain '{domain}' does not exist or could not be resolved (NXDOMAIN)."
#         )
#     except Exception:
#         # Gracefully proceed with scan even if local DNS lookup times out
#         return True

def verify_domain_resolvable(domain: str, timeout: float = 3.0) -> bool:
    """
    Verifies domain reachability with fallbacks to public DNS resolvers.
    Bypasses NXDOMAIN errors to prevent blocking scans for restricted or custom targets.
    """
    resolver = get_dns_resolver(timeout=timeout)
    
    # Configure public DNS fallback servers (Google / Cloudflare)
    resolver.nameservers = ['8.8.8.8', '1.1.1.1', '8.8.4.4']

    try:
        # Check primary DNS record types
        for record_type in ["SOA", "NS", "A", "MX"]:
            try:
                resolver.resolve(domain, record_type)
                return True
            except (dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NXDOMAIN):
                continue

        return True

    except Exception:
        # Gracefully proceed with scan even if local DNS lookup fails or times out
        return True

def execute_security_scan(domain: str) -> Tuple[int, List[CheckResult], List[str], Optional[CryptographicPosture], List[SecurityFinding], AiRiskScore, TlsAnomalyDetectionResult, str]:
    """
    Orchestrates DNS authentication, multi-protocol cryptographic inspection, AI risk scoring, and anomaly detection.
    """
    checks: List[CheckResult] = []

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

    # 5. Deep Cryptographic Posture Audit across Mail Endpoints (SMTP, IMAP, POP3)
    crypto_posture: Optional[CryptographicPosture] = None
    try:
        crypto_posture = evaluate_domain_crypto_posture(domain)
    except Exception as e:
        crypto_posture = CryptographicPosture(
            crypto_score=50,
            grade="C",
            protocols_audited=[],
            prioritized_findings=[
                SecurityFinding(
                    title="Cryptographic Discovery Error",
                    severity=FindingSeverity.LOW,
                    category="Crypto",
                    description=f"Automated mail discovery encountered an issue: {str(e)}",
                    recommendation="Ensure DNS nameservers for the domain are operating normally."
                )
            ]
        )

    # 6. AI Cryptographic Risk Scoring & Session Anomaly Detection
    ai_risk = compute_ai_cryptographic_risk(checks, crypto_posture)
    anomaly = get_anomaly_detector().detect_anomalies_in_posture(crypto_posture)

    # Compute blended score and prioritized security findings
    score, recommendations, prioritized_findings = calculate_overall_score(
        checks=checks,
        domain=domain,
        crypto_posture=crypto_posture
    )
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return score, checks, recommendations, crypto_posture, prioritized_findings, ai_risk, anomaly, scanned_at


@app.get("/")
def root():
    return {
        "service": "securemailscope-api",
        "version": "3.0.0",
        "status": "healthy",
        "endpoints": {
            "scan": "POST /api/scan",
            "crypto_probe": "POST /api/crypto/probe",
            "pcap_scan": "POST /api/scan/pcap",
            "html_report": "POST /api/scan/html",
            "pdf_report": "POST /api/scan/pdf",
            "forensic": "POST /api/scan/forensic",
            "health": "GET /health"
        }
    }


@app.get("/health")
def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/api/scan", response_model=ScanResponse)
def scan_domain(payload: ScanRequest):
    """
    Comprehensive Security Posture Scan:
    - DNS Authentication: SPF, DMARC, DKIM
    - Protocol & Cryptographic Inspection: MX routing, opportunistic STARTTLS, TLS version, cipher suite, Forward Secrecy, X.509 certificate chain
    - AI-based Cryptographic Risk Scoring & Session Anomaly Detection
    - Prioritized Security Findings sorted by severity.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, _, crypto_posture, prioritized_findings, ai_risk, anomaly, scanned_at = execute_security_scan(domain)

    return ScanResponse(
        domain=domain,
        score=score,
        checks=checks,
        crypto_posture=crypto_posture,
        ai_risk_score=ai_risk,
        anomaly_detection=anomaly,
        prioritized_findings=prioritized_findings,
        scanned_at=scanned_at
    )


@app.post("/api/crypto/probe", response_model=ProtocolAuditResult)
def probe_host(payload: CryptoProbeRequest):
    """
    Direct active TLS probe on any specific mail host, port, and protocol (SMTP, IMAP, POP3).
    Performs STARTTLS/direct TLS handshake and extracts complete cryptographic telemetry.
    """
    return probe_protocol_tls(
        host=payload.host,
        port=payload.port,
        protocol=payload.protocol,
        use_starttls=payload.use_starttls
    )


@app.post("/api/scan/pcap", response_model=PcapAnalysisResponse)
async def scan_pcap(file: UploadFile = File(...)):
    """
    Uploads a .pcap or .pcapng network capture file for passive analysis:
    - Complete TCP stream reconstruction
    - Automatic mail protocol identification (SMTP, IMAP, POP3, TLS)
    - STARTTLS negotiation and downgrade attack detection
    - Passive TLS handshake reconstruction and X.509 certificate extraction.
    """
    contents = await file.read()
    if not contents:
        raise HTTPException(status_code=400, detail="Empty PCAP file provided.")
    return analyze_pcap_data(contents, filename=file.filename or "capture.pcap")


@app.post("/api/scan/html", response_class=HTMLResponse)
def scan_domain_html(payload: ScanRequest):
    """
    Generates an executive-ready standalone HTML forensic report with dark styling,
    metrics cards, prioritized findings, certificate hierarchy, and print CSS.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, _, crypto_posture, _, ai_risk, anomaly, scanned_at = execute_security_scan(domain)

    html_content = generate_html_forensic_report(
        domain=domain,
        score=score,
        checks=checks,
        crypto_posture=crypto_posture,
        ai_risk=ai_risk,
        anomaly=anomaly,
        scanned_at=scanned_at
    )
    return HTMLResponse(content=html_content)


@app.post("/api/scan/pdf")
def scan_domain_pdf(payload: ScanRequest):
    """
    Scans domain and returns a downloadable binary PDF report.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, recommendations, _, _, _, _, scanned_at = execute_security_scan(domain)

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


@app.post("/api/scan/forensic")
def scan_domain_forensic(payload: ScanRequest):
    """
    Returns full cryptographic and forensic JSON telemetry including raw handshakes,
    AI risk scoring, anomaly detection, certificate parameters, and prioritized findings.
    """
    domain = payload.domain
    verify_domain_resolvable(domain)

    score, checks, recommendations, crypto_posture, prioritized_findings, ai_risk, anomaly, scanned_at = execute_security_scan(domain)

    return {
        "domain": domain,
        "score": score,
        "scanned_at": scanned_at,
        "dns_authentication": [c.model_dump() for c in checks],
        "cryptographic_posture": crypto_posture.model_dump() if crypto_posture else None,
        "ai_risk_assessment": ai_risk.model_dump(),
        "anomaly_detection": anomaly.model_dump(),
        "prioritized_findings": [f.model_dump() for f in prioritized_findings],
        "mitigation_actions": recommendations
    }