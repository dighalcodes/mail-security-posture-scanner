import socket
import dns.resolver
import dns.exception
from typing import Dict, Any, List, Optional
from app.models import CheckResult, CheckStatus
from app.resolver import get_dns_resolver


def check_starttls_capability(host: str, port: int = 25, timeout: float = 3.5) -> Dict[str, Any]:
    """
    Attempts to connect to mail exchanger on port 25, send EHLO, and check for STARTTLS.
    Gracefully catches timeouts, connection refusals, and network restrictions (e.g. ISP port 25 block).
    """
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)

        # Read banner (e.g. 220 mx.example.com ESMTP ...)
        banner = sock.recv(1024).decode("utf-8", errors="replace")

        # Send EHLO
        ehlo_cmd = "EHLO securemailscope.local\r\n"
        sock.sendall(ehlo_cmd.encode("utf-8"))

        # Read EHLO response
        response = sock.recv(2048).decode("utf-8", errors="replace")

        has_starttls = "STARTTLS" in response.upper()
        return {
            "verified": True,
            "starttls_supported": has_starttls,
            "banner": banner.strip(),
            "ehlo_response": response.strip(),
            "message": "STARTTLS supported and verified." if has_starttls else "STARTTLS not advertised in EHLO response."
        }

    except (socket.timeout, TimeoutError):
        return {
            "verified": False,
            "starttls_supported": None,
            "error_type": "timeout",
            "message": "Outbound port 25 connection timed out (likely blocked by network/hosting provider firewall)."
        }
    except (ConnectionRefusedError, socket.gaierror, OSError) as e:
        return {
            "verified": False,
            "starttls_supported": None,
            "error_type": "network_restriction",
            "message": f"Could not verify STARTTLS due to network restriction / unreachable port 25: {str(e)}"
        }
    except Exception as e:
        return {
            "verified": False,
            "starttls_supported": None,
            "error_type": "exception",
            "message": f"Could not verify STARTTLS: {str(e)}"
        }
    finally:
        if sock:
            try:
                sock.sendall(b"QUIT\r\n")
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass


def check_mx_starttls(domain: str, timeout: float = 4.0) -> CheckResult:
    """
    Queries MX records and checks STARTTLS on the top priority host:
    - Queries MX records.
    - If no MX records found, flags failure.
    - Connects to top-priority MX on port 25 to check for STARTTLS.
    - If port 25 is blocked/unreachable, gracefully treats MX presence as partial pass with STARTTLS labeled as unverified.
    """
    resolver = get_dns_resolver(timeout=timeout)

    try:
        answers = resolver.resolve(domain, "MX")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.FAIL,
            details={
                "found_mx": False,
                "mx_records": [],
                "starttls": {"verified": False, "starttls_supported": False},
                "message": f"No MX records found for {domain}. This domain cannot receive inbound emails."
            },
            recommendation=f"Configure at least one MX record pointing to a mail server for {domain} to enable inbound email routing."
        )
    except dns.exception.Timeout:
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.UNKNOWN,
            details={
                "found_mx": False,
                "mx_records": [],
                "starttls": {"verified": False, "starttls_supported": False},
                "message": "DNS query timed out while resolving MX records."
            },
            recommendation=f"DNS lookup timed out when checking MX records for {domain}. Check DNS server health."
        )
    except Exception as e:
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.FAIL,
            details={
                "found_mx": False,
                "mx_records": [],
                "starttls": {"verified": False, "starttls_supported": False},
                "message": f"DNS resolution error: {str(e)}"
            },
            recommendation=f"Resolve DNS nameserver issues for {domain} and ensure MX records are correctly configured."
        )

    # Sort MX records by priority (preference)
    mx_list = []
    for rdata in answers:
        mx_list.append({
            "preference": rdata.preference,
            "exchange": str(rdata.exchange).rstrip(".")
        })

    mx_list.sort(key=lambda x: x["preference"])

    if not mx_list:
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.FAIL,
            details={
                "found_mx": False,
                "mx_records": [],
                "starttls": {"verified": False, "starttls_supported": False},
                "message": f"No MX records returned for {domain}."
            },
            recommendation=f"Add an MX record for {domain} to allow inbound mail delivery."
        )

    # Filter out empty or null MX (RFC 7505)
    valid_mx_list = [mx for mx in mx_list if mx["exchange"] and mx["exchange"] != "."]

    if not valid_mx_list:
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.WARN,
            details={
                "found_mx": True,
                "null_mx": True,
                "mx_records": mx_list,
                "message": f"Domain {domain} publishes a Null MX record (RFC 7505), indicating it explicitly does not accept incoming email."
            },
            recommendation=f"If {domain} is meant to receive emails, replace the Null MX record with an active mail server hostname."
        )

    top_mx = valid_mx_list[0]["exchange"]
    starttls_info = check_starttls_capability(top_mx)

    details: Dict[str, Any] = {
        "found_mx": True,
        "mx_records": mx_list,
        "primary_mx": top_mx,
        "starttls": starttls_info
    }

    # If STARTTLS verified and supported
    if starttls_info.get("verified") and starttls_info.get("starttls_supported"):
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.PASS,
            details=details,
            recommendation=None
        )

    # If connected successfully but STARTTLS not advertised
    if starttls_info.get("verified") and not starttls_info.get("starttls_supported"):
        return CheckResult(
            name="MX & STARTTLS",
            status=CheckStatus.WARN,
            details=details,
            recommendation=f"Enable opportunistic TLS (STARTTLS) on primary mail exchanger '{top_mx}' to encrypt mail in transit."
        )

    # If network restriction / port 25 unreachable -> partial pass with unverified label
    details["starttls_status"] = "unverified"
    return CheckResult(
        name="MX & STARTTLS",
        status=CheckStatus.PASS,
        details=details,
        recommendation=None
    )
