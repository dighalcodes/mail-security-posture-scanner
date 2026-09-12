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


def calculate_overall_score(
    checks: List[CheckResult],
    domain: str,
    crypto_posture: Optional[CryptographicPosture] = None
) -> Tuple[int, List[str], List[SecurityFinding]]:
    """
    Calculates 0-100 overall score and builds deduplicated prioritized security findings.
    Blends DNS authentication score (60%) with Cryptographic Posture score (40%).
    """
    dns_score = 0.0
    recommendations: List[str] = []

    for check in checks:
        weight = CHECK_WEIGHTS.get(check.name, 25)
        status = check.status
        details = check.details if isinstance(check.details, dict) else {}

        if status == CheckStatus.PASS:
            if check.name == "MX & STARTTLS" and details.get("starttls_status") == "unverified":
                dns_score += weight * 0.80
            else:
                dns_score += weight
        elif status == CheckStatus.WARN:
            dns_score += weight * 0.50
        elif status == CheckStatus.FAIL:
            dns_score += 0.0
        elif status == CheckStatus.UNKNOWN:
            dns_score += weight * 0.50

        if status in [CheckStatus.WARN, CheckStatus.FAIL, CheckStatus.UNKNOWN]:
            rec = check.recommendation
            if not rec:
                fallback_template = DEFAULT_RECOMMENDATIONS.get((check.name, status))
                if fallback_template:
                    rec = fallback_template.replace("{domain}", domain)
            if rec and rec not in recommendations:
                recommendations.append(rec)

    # Blend with crypto_score if available
    if crypto_posture and crypto_posture.protocols_audited:
        final_score = int(round(dns_score * 0.60 + crypto_posture.crypto_score * 0.40))
    else:
        final_score = int(round(dns_score))

    final_score = max(0, min(100, final_score))

    # Collect and prioritize all findings
    dns_findings = extract_dns_findings(checks, domain)
    crypto_findings = crypto_posture.prioritized_findings if crypto_posture else []

    combined_findings: List[SecurityFinding] = []
    seen = set()

    for f in crypto_findings + dns_findings:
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

    return final_score, recommendations, combined_findings
