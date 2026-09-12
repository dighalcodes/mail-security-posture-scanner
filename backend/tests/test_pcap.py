import sys
import tempfile
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from scapy.all import IP, TCP, wrpcap
from fastapi.testclient import TestClient
from app.main import app
from app.pcap.stream_reconstructor import analyze_pcap_data

client = TestClient(app)


def _build_synthetic_smtp_tls_pcap() -> bytes:
    """Constructs synthetic packets simulating SMTP STARTTLS and TLS ClientHello."""
    pkts = []

    # 1. Server Banner
    p1 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=25, dport=45000, seq=1000) / b"220 mail.corp.net ESMTP Postfix\r\n"
    pkts.append(p1)

    # 2. Client EHLO
    p2 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=45000, dport=25, seq=2000) / b"EHLO client.corp.net\r\n"
    pkts.append(p2)

    # 3. Server 250 with STARTTLS
    p3 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=25, dport=45000, seq=1032) / b"250-mail.corp.net\r\n250-STARTTLS\r\n250 OK\r\n"
    pkts.append(p3)

    # 4. Client STARTTLS
    p4 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=45000, dport=25, seq=2023) / b"STARTTLS\r\n"
    pkts.append(p4)

    # 5. Server 220 Ready to start TLS
    p5 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=25, dport=45000, seq=1080) / b"220 2.0.0 Ready to start TLS\r\n"
    pkts.append(p5)

    # 6. TLS ClientHello Record:
    # ContentType=22 (Handshake), Version=0x0303 (TLS 1.2), Length=43
    # Handshake: Type=1 (ClientHello), Length=39, Version=0x0303, Random (32B), SessIdLen=0, CiphersLen=2 (0xc02f), CompLen=1 (0)
    tls_payload = (
        b"\x16\x03\x03\x00\x2b"                     # Record Header
        b"\x01\x00\x00\x27"                         # ClientHello Header
        b"\x03\x03"                                 # TLS 1.2
        + (b"\xaa" * 32)                            # Random
        + b"\x00"                                   # Session ID Len = 0
        + b"\x00\x02\xc0\x2f"                       # Cipher Suite: ECDHE-RSA-AES128-GCM-SHA256
        + b"\x01\x00"                               # Compression: NULL
    )
    p6 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=45000, dport=25, seq=2033) / tls_payload
    pkts.append(p6)

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        wrpcap(tmp.name, pkts)
        tmp_path = tmp.name

    with open(tmp_path, "rb") as f:
        data = f.read()

    os.remove(tmp_path)
    return data


def test_pcap_stream_reconstruction():
    pcap_data = _build_synthetic_smtp_tls_pcap()
    result = analyze_pcap_data(pcap_data, filename="synthetic_test.pcap")

    assert result.total_packets == 6
    assert result.total_tcp_streams == 1
    assert "SMTP" in result.identified_protocols

    stream = result.streams[0]
    assert stream.protocol == "SMTP"
    assert stream.starttls_detected is True
    assert stream.tls_handshake_detected is True
    assert stream.tls_version == "TLSv1.2"
    print(f"PASS: test_pcap_stream_reconstruction (Stream ID: {stream.stream_id}, Protocol: {stream.protocol}, STARTTLS: {stream.starttls_detected})")


def test_pcap_upload_endpoint():
    pcap_data = _build_synthetic_smtp_tls_pcap()
    response = client.post(
        "/api/scan/pcap",
        files={"file": ("test_mail.pcap", pcap_data, "application/vnd.tcpdump.pcap")}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["filename"] == "test_mail.pcap"
    assert data["total_tcp_streams"] == 1
    assert data["streams"][0]["starttls_detected"] is True
    print("PASS: test_pcap_upload_endpoint (POST /api/scan/pcap)")


if __name__ == "__main__":
    test_pcap_stream_reconstruction()
    test_pcap_upload_endpoint()
    print("\nALL PCAP STREAM RECONSTRUCTION TESTS PASSED!")
