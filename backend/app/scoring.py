from typing import List, Dict, Tuple
from app.models import CheckResult, CheckStatus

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


def calculate_overall_score(checks: List[CheckResult], domain: str) -> Tuple[int, List[str]]:
    """
    Calculates 0-100 overall score and builds a deduplicated list of plain-English mitigation recommendations.
    """
    total_score = 0.0
    recommendations: List[str] = []

    for check in checks:
        weight = CHECK_WEIGHTS.get(check.name, 25)
        status = check.status
        details = check.details if isinstance(check.details, dict) else {}

        # Determine points for this check
        if status == CheckStatus.PASS:
            # Special case for MX with unverified STARTTLS due to port 25 block
            if check.name == "MX & STARTTLS" and details.get("starttls_status") == "unverified":
                total_score += weight * 0.80  # 20 out of 25 pts
            else:
                total_score += weight
        elif status == CheckStatus.WARN:
            total_score += weight * 0.50
        elif status == CheckStatus.FAIL:
            total_score += 0.0
        elif status == CheckStatus.UNKNOWN:
            total_score += weight * 0.50

        # Collect plain-English recommendations for WARN and FAIL
        if status in [CheckStatus.WARN, CheckStatus.FAIL, CheckStatus.UNKNOWN]:
            rec = check.recommendation
            if not rec:
                fallback_template = DEFAULT_RECOMMENDATIONS.get((check.name, status))
                if fallback_template:
                    rec = fallback_template.replace("{domain}", domain)
            if rec and rec not in recommendations:
                recommendations.append(rec)

    final_score = int(round(min(100.0, max(0.0, total_score))))
    return final_score, recommendations
