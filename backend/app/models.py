from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator
import re


class CheckStatus(str, Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    UNKNOWN = "unknown"


class CheckResult(BaseModel):
    name: str = Field(..., description="Name of the check (e.g., SPF, DMARC, DKIM, MX & STARTTLS)")
    status: CheckStatus = Field(..., description="pass, warn, fail, or unknown")
    details: Any = Field(..., description="Detailed diagnostic data or raw findings for this check")
    recommendation: Optional[str] = Field(None, description="Actionable plain-English mitigation advice if warned or failed")


class ScanRequest(BaseModel):
    domain: str = Field(..., description="Domain name to scan (e.g. google.com)")

    @field_validator("domain")
    @classmethod
    def clean_and_validate_domain(cls, v: str) -> str:
        domain = v.strip().lower()
        # Remove protocol if user typed http:// or https://
        domain = re.sub(r"^https?://", "", domain)
        # Remove trailing path or query
        domain = domain.split("/")[0].split("?")[0].split(":")[0]
        # Remove email username if user typed user@domain.com
        if "@" in domain:
            domain = domain.split("@")[-1]

        # Domain regex validation
        domain_pattern = r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
        if not re.match(domain_pattern, domain):
            raise ValueError(f"Invalid domain name format: '{v}'")
        return domain


class ScanResponse(BaseModel):
    domain: str
    score: int = Field(..., ge=0, le=100, description="Overall email security posture score (0-100)")
    checks: List[CheckResult]
    scanned_at: str
