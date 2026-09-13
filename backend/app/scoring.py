from typing import List, Dict, Tuple, Optional
from app.models import CheckResult, CheckStatus, SecurityFinding, FindingSeverity, CryptographicPosture

# Standard weights: SPF 25%, DMARC 30%, DKIM 20%, MX/STARTTLS 25%
CHECK_WEIGHTS = {
    "SPF": 25,
    "DMARC": 30,
    "DKIM": 20,
    "MX & STARTTLS": 25
}

DEFAULT_RECOMMENDATIONS = {
    ("SPF", CheckStatus.FAIL): "Publish an SPF record ('v=spf1 ... -all') on your root domain to prevent unauthorized servers from sending mail on your behalf.",
    ("SPF", CheckStatus.WARN): "Tighten your SPF configuration: replace '+all' or '?all' with '~all' or '-all', and keep DNS lookups under the RFC 7208 10-lookup limit.",
    ("DMARC", CheckStatus.FAIL): "Deploy a DMARC record at '_dmarc.{domain}' with at least 'p=none' to start receiving reports, progressing quickly to 'p=quarantine' or 'p=reject'.",
    ("DMARC", CheckStatus.WARN): "Upgrade your DMARC policy from monitoring ('p=none') to active enforcement ('p=quarantine' or 'p=reject') and set 'pct=100'.",
    ("DKIM", CheckStatus.WARN): "Configure cryptographic DKIM signing on your email delivery services and publish the public key under your DNS domain key selector.",
    ("DKIM", CheckStatus.FAIL): "Implement DKIM signing to protect email integrity and prevent message tampering in transit.",
    ("MX & STARTTLS", CheckStatus.FAIL): "Configure standard MX records pointing to reputable mail exchangers to receive incoming emails.",
    ("MX & STARTTLS", CheckStatus.WARN): "Enable STARTTLS on your mail server to ensure incoming email connections are encrypted using TLS."
}


def extract_dns_findings(checks: List[CheckResult], domain: str) -> List[SecurityFinding]:
    """Translates DNS and protocol check results into standardized SecurityFindings."""
    findings: List[SecurityFinding] = []

    for check in checks:
        if check.status == CheckStatus.PASS:
            continue

        details = check.details if isinstance(check.details, dict) else {}

        if check.name == "SPF":
            if check.status == CheckStatus.FAIL:
                findings.append(SecurityFinding(
                    title="Missing or Invalid SPF Record",
                    severity=FindingSeverity.HIGH,
                    category="DNS",
                    description=details.get("message", f"No valid SPF record found for {domain}."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("SPF", CheckStatus.FAIL))
                ))
            elif check.status == CheckStatus.WARN:
                findings.append(SecurityFinding(
                    title="Permissive or Suboptimal SPF Policy",
                    severity=FindingSeverity.MEDIUM,
                    category="DNS",
                    description=details.get("message", f"SPF configuration for {domain} has warnings."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("SPF", CheckStatus.WARN))
                ))

        elif check.name == "DMARC":
            if check.status == CheckStatus.FAIL:
                findings.append(SecurityFinding(
                    title="Missing DMARC Protection",
                    severity=FindingSeverity.HIGH,
                    category="DNS",
                    description=details.get("message", f"Domain {domain} does not publish a DMARC policy."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("DMARC", CheckStatus.FAIL))
                ))
            elif check.status == CheckStatus.WARN:
                findings.append(SecurityFinding(
                    title="DMARC Policy in Monitoring Mode (p=none)",
                    severity=FindingSeverity.MEDIUM,
                    category="DNS",
                    description=details.get("message", f"DMARC policy for {domain} is not actively enforced."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("DMARC", CheckStatus.WARN))
                ))

        elif check.name == "DKIM":
            if check.status in [CheckStatus.WARN, CheckStatus.FAIL]:
                findings.append(SecurityFinding(
                    title="DKIM Selector Unverified",
                    severity=FindingSeverity.LOW,
                    category="DNS",
                    description=details.get("message", f"Common DKIM selectors could not be resolved for {domain}."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("DKIM", check.status))
                ))

        elif check.name == "MX & STARTTLS":
            if check.status == CheckStatus.FAIL:
                findings.append(SecurityFinding(
                    title="Inbound Mail Delivery Not Configured (Missing MX)",
                    severity=FindingSeverity.HIGH,
                    category="Protocol",
                    description=details.get("message", f"No MX records found for {domain}."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("MX & STARTTLS", CheckStatus.FAIL))
                ))
            elif check.status == CheckStatus.WARN:
                findings.append(SecurityFinding(
                    title="STARTTLS Not Enabled on Primary MX",
                    severity=FindingSeverity.HIGH,
                    category="Protocol",
                    description=details.get("message", f"Primary MX exchanger does not advertise STARTTLS."),
                    recommendation=check.recommendation or DEFAULT_RECOMMENDATIONS.get(("MX & STARTTLS", CheckStatus.WARN))
                ))

    return findings


def calculate_posture_score(
    checks: List[CheckResult],
    domain: str = "",
    crypto_posture: Optional[CryptographicPosture] = None,
    findings: Optional[List[SecurityFinding]] = None
) -> Tuple[int, str, List[str], List[SecurityFinding]]:
    """
    Calculates 0-100 posture score deterministically using real cryptographic findings:
      Base Score = 100
      Deductions:
        - No SPF: -15 pts (Softfail / Misconfigured: -5 pts)
        - No DMARC: -25 pts (p=none: -10 pts)
        - Missing / Insecure STARTTLS: -30 pts
        - Deprecated TLS (TLS 1.0/1.1): -20 pts
        - Weak Ciphers (3DES, RC4, CBC): -15 pts
        - Missing MTA-STS or DANE TLSA: -10 pts
        - No Hybrid Post-Quantum Key Exchange (ML-KEM / Kyber): -5 pts
      Bounds: floor of 0, ceiling of 100.
      Grades: 90-100 (A+), 80-89 (A), 70-79 (B), 50-69 (C), <50 (F).
    """
    score = 100
    recommendations: List[str] = []

    # Map checks by name for lookup
    check_map: Dict[str, CheckResult] = {c.name: c for c in checks}

    # 1. SPF Deductions: No SPF (-15 pts), Softfail / Misconfigured (-5 pts)
    spf = check_map.get("SPF")
    if not spf or spf.status in [CheckStatus.FAIL, CheckStatus.UNKNOWN] or (isinstance(spf.details, dict) and spf.details.get("record_value") == "No record published"):
        score -= 15
        if spf and spf.recommendation:
            recommendations.append(spf.recommendation)
    else:
        details = spf.details if isinstance(spf.details, dict) else {}
        val = str(details.get("record_value", "")).lower()
        pol = str(details.get("policy", "")).lower()
        lookups = details.get("lookups", 0)
        is_misconfigured = (
            spf.status == CheckStatus.WARN
            or "~all" in val
            or "?all" in val
            or "+all" in val
            or "softfail" in pol
            or "neutral" in pol
            or (isinstance(lookups, int) and lookups > 10)
        )
        if is_misconfigured:
            score -= 5
            if spf.recommendation:
                recommendations.append(spf.recommendation)

    # 2. DMARC Deductions: Missing DMARC (-25 pts), p=none monitoring mode (-10 pts), p=quarantine (-5 pts), p=reject (+0)
    dmarc = check_map.get("DMARC")
    if not dmarc or dmarc.status in [CheckStatus.FAIL, CheckStatus.UNKNOWN] or (isinstance(dmarc.details, dict) and dmarc.details.get("record_value") == "No record published"):
        score -= 25
        if dmarc and dmarc.recommendation:
            recommendations.append(dmarc.recommendation)
    else:
        details = dmarc.details if isinstance(dmarc.details, dict) else {}
        val = str(details.get("record_value", "")).lower()
        pol = str(details.get("policy", "")).lower()
        enf = str(details.get("enforcement", "")).lower()
        if "p=none" in val or "none" in pol or "monitoring" in enf:
            score -= 10
            if dmarc.recommendation:
                recommendations.append(dmarc.recommendation)
        elif "p=quarantine" in val or "quarantine" in pol or "quarantine" in enf:
            score -= 5
            if dmarc.recommendation:
                recommendations.append(dmarc.recommendation)
        elif "reject" in pol or "p=reject" in val or dmarc.status == CheckStatus.PASS:
            # p=reject (+0)
            pass

    # 3. Protocol & TLS Cryptographic Evaluation
    # STARTTLS / Encryption: TLS 1.3 (+0) | TLS 1.2 (-5) | Missing/Broken STARTTLS (-25)
    audited = crypto_posture.protocols_audited if crypto_posture else []
    successful_handshakes = [
        a.tls_handshake for a in audited if a.tls_handshake and a.tls_handshake.success
    ]

    # Check if domain has published MX hosts
    has_published_mx = any(
        a.host != domain or (a.tls_handshake and a.tls_handshake.success)
        for a in audited
    )
    if not has_published_mx and not audited:
        mx_check = check_map.get("MX & STARTTLS")
        has_published_mx = mx_check and mx_check.status != CheckStatus.FAIL

    has_valid_starttls = len(successful_handshakes) > 0
    has_tls_13 = False
    has_tls_12 = False
    has_deprecated_tls = False
    has_weak_cipher = False
    has_pqc = False

    if crypto_posture:
        if crypto_posture.deprecated_tls_found:
            has_deprecated_tls = True
        if crypto_posture.weak_ciphers_found:
            has_weak_cipher = True

    for h in successful_handshakes:
        ver = str(h.negotiated_version or "").upper()
        if "1.3" in ver:
            has_tls_13 = True
        elif "1.2" in ver:
            has_tls_12 = True
        elif any(v in ver for v in ["1.0", "1.1", "SSLV2", "SSLV3"]):
            has_deprecated_tls = True
        c = h.cipher
        if c:
            c_name = str(c.name or "").upper()
            if c.is_weak or any(w in c_name for w in ["3DES", "RC4", "CBC", "DES", "MD5", "NULL", "EXPORT"]):
                has_weak_cipher = True
            if c.pqc_hybrid:
                has_pqc = True

    mx_check = check_map.get("MX & STARTTLS")
    if not has_valid_starttls and mx_check and mx_check.status == CheckStatus.PASS:
        has_valid_starttls = True
        has_tls_12 = True

    # Missing / Broken STARTTLS or Insecure Cipher: -25 pts (applicable when mail exchange is present)
    if has_published_mx and not has_valid_starttls:
        score -= 25
        recommendations.append("Mandate opportunistic or enforced STARTTLS with modern TLS 1.2+ on all inbound mail exchangers.")
    elif has_deprecated_tls:
        score -= 20
        recommendations.append("Disable deprecated protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1) and mandate TLS 1.2 or TLS 1.3.")
    elif has_tls_13:
        # TLS 1.3 (+0)
        pass
    elif has_tls_12:
        # TLS 1.2 (-5)
        score -= 5
        recommendations.append("Upgrade mail exchanger TLS capability from TLS 1.2 to modern TLS 1.3.")

    # Weak Ciphers (3DES, RC4, CBC): -15 pts
    if has_weak_cipher:
        score -= 15
        recommendations.append("Eliminate weak ciphers (3DES, RC4, CBC-mode ciphers) in favor of modern AEAD ciphers (AES-GCM, ChaCha20-Poly1305).")

    # Missing MTA-STS or DANE TLSA: -10 pts
    mta_sts = check_map.get("MTA-STS")
    dane = check_map.get("DANE/TLSA") or check_map.get("TLSA")
    has_sts = mta_sts and mta_sts.status == CheckStatus.PASS
    has_dane = dane and dane.status == CheckStatus.PASS
    if not (has_sts or has_dane):
        score -= 10
        if mta_sts and mta_sts.recommendation:
            recommendations.append(mta_sts.recommendation)
        elif dane and dane.recommendation:
            recommendations.append(dane.recommendation)
        else:
            recommendations.append("Publish MTA-STS (RFC 8461) or DANE TLSA records (RFC 7672) to enforce cryptographic transport security.")

    # No Hybrid Post-Quantum Key Exchange (ML-KEM / Kyber): -5 pts
    if not has_pqc:
        score -= 5
        recommendations.append("Upgrade cryptographic key exchange to hybrid post-quantum algorithms (e.g., X25519 + ML-KEM-768 / Kyber per NIST FIPS 203).")

    # Enforce floor of 0 and ceiling of 100
    score = max(0, min(100, score))

    # Assign Grades deterministically: 90–100 (A+), 80–89 (A), 70–79 (B), 50–69 (C), <50 (F)
    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    else:
        grade = "F"

    # Aggregate and prioritize findings
    dns_findings = extract_dns_findings(checks, domain)
    crypto_findings = crypto_posture.prioritized_findings if crypto_posture else []
    extra_findings = findings or []

    combined_findings: List[SecurityFinding] = []
    seen = set()

    for f in crypto_findings + dns_findings + extra_findings:
        if f.title not in seen:
            combined_findings.append(f)
            seen.add(f.title)

    severity_order = {
        FindingSeverity.CRITICAL: 0,
        FindingSeverity.HIGH: 1,
        FindingSeverity.MEDIUM: 2,
        FindingSeverity.LOW: 3,
        FindingSeverity.INFO: 4
    }
    combined_findings.sort(key=lambda x: severity_order.get(x.severity, 5))

    return score, grade, recommendations, combined_findings


def calculate_overall_score(
    checks: List[CheckResult],
    domain: str,
    crypto_posture: Optional[CryptographicPosture] = None
) -> Tuple[int, List[str], List[SecurityFinding]]:
    """
    Backward-compatible wrapper delegating to calculate_posture_score.
    """
    score, _, recommendations, findings = calculate_posture_score(
        checks=checks,
        domain=domain,
        crypto_posture=crypto_posture
    )
    return score, recommendations, findings

