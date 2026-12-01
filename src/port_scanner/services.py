"""
Service registry, protocol-aware banner probes, and exposure advisory metadata.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple


SERVICE_CATALOG: Dict[int, Tuple[str, str]] = {
    21: ("FTP", "Cleartext credentials risk — prefer SFTP/FTPS"),
    22: ("SSH", "Verify key-based auth & disable root password login"),
    23: ("Telnet", "Unencrypted legacy protocol — disable and migrate to SSH"),
    25: ("SMTP", "Confirm STARTTLS enforcement and relay restrictions"),
    53: ("DNS", "Check for open recursion and zone transfer restrictions"),
    80: ("HTTP", "Unencrypted web traffic — redirect to HTTPS with HSTS"),
    110: ("POP3", "Cleartext mail retrieval — enforce TLS (port 995)"),
    139: ("NetBIOS", "Legacy Windows file sharing — restrict to internal VLAN"),
    143: ("IMAP", "Cleartext mail access — enforce IMAPS (port 993)"),
    443: ("HTTPS", "Verify TLS 1.2+/1.3 cipher suite & certificate validity"),
    445: ("SMB", "High-value lateral movement target — never expose to WAN"),
    1433: ("MSSQL", "Database port — restrict to application subnet"),
    3306: ("MySQL", "Database port — bind to localhost or private VPC"),
    3389: ("RDP", "High brute-force target — gate behind VPN & NLA"),
    5432: ("PostgreSQL", "Database port — enforce TLS & pg_hba allowlists"),
    6379: ("Redis", "Often unauthenticated by default — bind internally"),
    8000: ("HTTP-Alt", "Development/API web server — check exposure"),
    8080: ("HTTP-Proxy", "Alternate HTTP/proxy — verify authentication"),
    8443: ("HTTPS-Alt", "Alternate HTTPS service — audit TLS configuration"),
    27017: ("MongoDB", "NoSQL database — enforce authentication & private bind"),
}

HTTP_PORTS = {80, 443, 8000, 8080, 8443, 8888, 3000, 5000}


def identify_service(port: int) -> str:
    if port in SERVICE_CATALOG:
        return SERVICE_CATALOG[port][0]
    return "Unknown"


def get_risk_note(port: int) -> str:
    if port in SERVICE_CATALOG:
        return SERVICE_CATALOG[port][1]
    return "Verify necessity and apply firewall allowlisting"


def probe_payload_for_port(port: int, host: str) -> Optional[bytes]:
    if port in HTTP_PORTS:
        return f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
    if port == 6379:
        return b"INFO server\r\n"
    return None
