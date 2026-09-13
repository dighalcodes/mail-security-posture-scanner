import io
import os
import tempfile
import base64
import logging
import warnings
import re
from datetime import datetime, timezone
from typing import Dict, List, Tuple, Any, Optional

# Suppress scapy runtime warnings
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
warnings.filterwarnings("ignore", module="scapy")

from scapy.all import rdpcap, TCP, IP, IPv6
from app.models import (
    PcapAnalysisResponse,
    TcpStreamSummary,
    SecurityFinding,
    FindingSeverity,
    CertificateInfo
)
from app.pcap.tls_reconstructor import parse_tls_records_from_stream


def identify_protocol(sport: int, dport: int, payload: bytes) -> str:
    """Identifies protocol based on well-known ports and initial payload signatures."""
    ports = {sport, dport}
    if 25 in ports or 587 in ports:
        return "SMTP"
    if 465 in ports:
        return "SMTP (SMTPS)"
    if 143 in ports:
        return "IMAP"
    if 993 in ports:
        return "IMAP (IMAPS)"
    if 110 in ports:
        return "POP3"
    if 995 in ports:
        return "POP3 (POP3S)"

    sample = payload[:300].decode("utf-8", errors="ignore").upper()
    if "220 " in sample and ("SMTP" in sample or "ESMTP" in sample or "MAIL" in sample):
        return "SMTP"
    if "* OK" in sample and ("IMAP" in sample or "CAPABILITY" in sample):
        return "IMAP"
    if "+OK" in sample:
        return "POP3"
    if payload.startswith(b"\x16\x03"):
        return "TLS"

    return "TCP/Unknown"


def detect_cleartext_credentials(text: str) -> List[Tuple[str, str]]:
    """
    Detects exposed passwords or credentials in plaintext mail sessions (SMTP/IMAP/POP3).
    Returns list of (type, masked_token) tuples.
    """
    findings = []
    
    # POP3 USER / PASS
    pop3_pass = re.findall(r"\bPASS\s+([^\r\n]+)", text, re.IGNORECASE)
    for p in pop3_pass:
        masked = p[:2] + "****" if len(p) > 2 else "****"
        findings.append(("POP3 Cleartext Password", masked))

    # IMAP LOGIN user pass
    imap_login = re.findall(r"\bLOGIN\s+([^\s\r\n]+)\s+([^\r\n]+)", text, re.IGNORECASE)
    for u, p in imap_login:
        masked_p = p[:2] + "****" if len(p) > 2 else "****"
        findings.append(("IMAP Cleartext Login", f"User: {u}, Pass: {masked_p}"))

    # SMTP AUTH PLAIN or AUTH LOGIN tokens
    auth_plain = re.findall(r"\bAUTH\s+PLAIN\s+([A-Za-z0-9+/=]{8,})", text, re.IGNORECASE)
    for token in auth_plain:
        try:
            decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
            parts = decoded.split("\x00")
            user = parts[1] if len(parts) > 1 else "user"
            findings.append(("SMTP Cleartext AUTH PLAIN", f"User: {user} [Base64 token exposed]"))
        except Exception:
            findings.append(("SMTP Cleartext AUTH PLAIN", "Base64 token exposed"))

    return findings


def analyze_pcap_stream(pcap_bytes: bytes, filename: str = "capture.pcap") -> PcapAnalysisResponse:
    """
    High-density passive PCAP/PCAPNG forensic reconstructor:
    - Bidirectional TCP session reassembly across SMTP (25, 465, 587), IMAP (143, 993), POP3 (110, 995).
    - Detects protocol state transitions: Plaintext EHLO/CAPA -> STARTTLS/STLS -> TLS Record (0x16 0x03).
    - Detects unencrypted authentication and credential exposure.
    - Flags STARTTLS stripping and downgrade attacks.
    - Parses ClientHello/ServerHello TLS handshakes and extracts X.509 leaf certificates with SHA-256 fingerprints.
    """
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(pcap_bytes)
        tmp_path = tmp.name

    try:
        packets = rdpcap(tmp_path)
    except Exception as e:
        # Fallback empty response on malformed capture file
        return PcapAnalysisResponse(
            filename=filename,
            total_packets=0,
            total_tcp_streams=0,
            identified_protocols=[],
            streams=[],
            summary_findings=[
                SecurityFinding(
                    title="PCAP Reassembly Error",
                    severity=FindingSeverity.HIGH,
                    category="Forensics",
                    description=f"Could not parse capture file: {str(e)}",
                    recommendation="Ensure the file is a valid libpcap (.pcap) or pcapng packet capture."
                )
            ],
            processed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        )
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    total_packets = len(packets)
    streams: Dict[Tuple, Dict[str, Any]] = {}
    stream_counter = 0

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue

        ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if not ip_layer:
            continue

        tcp_layer = pkt.getlayer(TCP)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)

        flow_key = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))

        if flow_key not in streams:
            stream_counter += 1
            streams[flow_key] = {
                "stream_id": stream_counter,
                "client_ip": src_ip,
                "client_port": src_port,
                "server_ip": dst_ip,
                "server_port": dst_port,
                "packets": 0,
                "client_bytes": 0,
                "server_bytes": 0,
                "all_payload": bytearray(),
                "client_text": "",
                "server_text": ""
            }

        s_entry = streams[flow_key]
        s_entry["packets"] += 1

        payload = bytes(tcp_layer.payload)
        if payload:
            if src_ip == s_entry["client_ip"] and src_port == s_entry["client_port"]:
                s_entry["client_bytes"] += len(payload)
                s_entry["client_text"] += payload.decode("utf-8", errors="ignore")
            else:
                s_entry["server_bytes"] += len(payload)
                s_entry["server_text"] += payload.decode("utf-8", errors="ignore")
            s_entry["all_payload"].extend(payload)

    stream_summaries: List[TcpStreamSummary] = []
    identified_protocols = set()
    all_summary_findings: List[SecurityFinding] = []

    for flow in streams.values():
        combined_payload = bytes(flow["all_payload"])
        protocol = identify_protocol(flow["client_port"], flow["server_port"], combined_payload)
        identified_protocols.add(protocol)

        combined_text = combined_payload.decode("utf-8", errors="ignore")
        upper_text = combined_text.upper()

        # Check for STARTTLS advertisement and negotiation
        starttls_advertised = "STARTTLS" in flow["server_text"].upper() or "STLS" in flow["server_text"].upper()
        starttls_requested = "STARTTLS" in flow["client_text"].upper() or "STLS" in flow["client_text"].upper()
        starttls_detected = starttls_advertised or starttls_requested

        # Check for TLS Handshake record (0x16 0x03)
        tls_detected = b"\x16\x03" in combined_payload
        tls_version = None
        cipher_suite = None
        cert_info = None
        findings: List[SecurityFinding] = []

        if tls_detected:
            tls_idx = combined_payload.find(b"\x16\x03")
            if tls_idx >= 0:
                tls_data = combined_payload[tls_idx:]
                handshake = parse_tls_records_from_stream(tls_data)
                tls_version = handshake.negotiated_version or handshake.client_version
                cipher_suite = handshake.selected_cipher
                cert_info = handshake.certificate_info
                findings.extend(handshake.findings)

        # 1. Plaintext credential exposure detection
        cred_leaks = detect_cleartext_credentials(combined_text)
        for leak_type, leak_details in cred_leaks:
            findings.append(SecurityFinding(
                title=f"Cleartext Credential Exposure ({leak_type})",
                severity=FindingSeverity.CRITICAL,
                category="Forensics",
                description=f"Stream #{flow['stream_id']} ({protocol}) transmitted cleartext authentication credentials over unencrypted TCP session ({leak_details}).",
                recommendation="Enforce mandatory TLS encryption before allowing user authentication commands (RFC 8314)."
            ))

        # 2. STARTTLS Stripping / Downgrade Attack
        if starttls_requested and not tls_detected:
            findings.append(SecurityFinding(
                title="STARTTLS Stripping / Downgrade Attack Detected",
                severity=FindingSeverity.CRITICAL,
                category="Protocol",
                description=f"Stream #{flow['stream_id']} requested STARTTLS in plaintext, but negotiation was dropped or intercepted and no TLS records followed.",
                recommendation="Deploy MTA-STS (RFC 8461) and DANE/TLSA (RFC 7672) to enforce strict encrypted transport and thwart active MitM stripping attacks."
            ))
        elif not tls_detected and not starttls_detected and protocol in ["SMTP", "IMAP", "POP3"]:
            findings.append(SecurityFinding(
                title=f"Unencrypted {protocol} Session in Cleartext",
                severity=FindingSeverity.HIGH,
                category="Protocol",
                description=f"Stream #{flow['stream_id']} transmitted {protocol} traffic completely in the clear without STARTTLS or direct TLS.",
                recommendation=f"Configure MTA to enforce mandatory TLS encryption on {protocol} ports."
            ))

        all_summary_findings.extend(findings)

        summary = TcpStreamSummary(
            stream_id=flow["stream_id"],
            client_ip=flow["client_ip"],
            client_port=flow["client_port"],
            server_ip=flow["server_ip"],
            server_port=flow["server_port"],
            protocol=protocol,
            packet_count=flow["packets"],
            client_bytes=flow["client_bytes"],
            server_bytes=flow["server_bytes"],
            starttls_detected=starttls_detected,
            tls_handshake_detected=tls_detected,
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            certificate_extracted=cert_info is not None,
            certificate_info=cert_info,
            findings=findings
        )
        stream_summaries.append(summary)

    # Deduplicate summary findings
    unique_findings: List[SecurityFinding] = []
    seen = set()
    for f in all_summary_findings:
        if f.title not in seen:
            unique_findings.append(f)
            seen.add(f.title)

    severity_order = {
        FindingSeverity.CRITICAL: 0,
        FindingSeverity.HIGH: 1,
        FindingSeverity.MEDIUM: 2,
        FindingSeverity.LOW: 3,
        FindingSeverity.INFO: 4
    }
    unique_findings.sort(key=lambda x: severity_order.get(x.severity, 5))

    return PcapAnalysisResponse(
        filename=filename,
        total_packets=total_packets,
        total_tcp_streams=len(streams),
        identified_protocols=sorted(list(identified_protocols)),
        streams=stream_summaries,
        summary_findings=unique_findings,
        processed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
