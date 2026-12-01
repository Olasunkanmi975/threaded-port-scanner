"""
High-throughput concurrent TCP port scanner and service banner grabber.
Supports single hostnames/IPs, CIDR subnets, port lists, and port ranges.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Sequence

from .services import SERVICE_CATALOG, get_risk_note, identify_service, probe_payload_for_port


@dataclass
class PortFinding:
    host: str
    port: int
    protocol: str
    state: str
    service: str
    banner: str
    latency_ms: float
    risk_note: str

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "banner": self.banner,
            "latency_ms": round(self.latency_ms, 2),
            "risk_note": self.risk_note,
        }


@dataclass
class ScanReport:
    targets: List[str]
    ports_scanned_per_host: int
    started_at: str
    duration_seconds: float
    findings: List[PortFinding]

    def to_dict(self) -> dict:
        return {
            "started_at": self.started_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "targets": self.targets,
            "ports_scanned_per_host": self.ports_scanned_per_host,
            "open_ports_found": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_targets(target_spec: str) -> List[str]:
    """Expand a single IP/hostname or IPv4 CIDR block into target host strings."""
    spec = target_spec.strip()
    if "/" in spec:
        network = ipaddress.ip_network(spec, strict=False)
        hosts = [str(ip) for ip in network.hosts()]
        return hosts if hosts else [str(network.network_address)]
    return [socket.gethostbyname(spec)]


def parse_ports(port_spec: str) -> List[int]:
    """Parse 'common', 'top1000', comma-separated ports, or ranges like '20-1024,8080'."""
    spec = port_spec.strip().lower()
    if spec == "common":
        return sorted(SERVICE_CATALOG.keys())
    if spec == "top1000":
        return list(range(1, 1001))

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number: {p}")
            ports.add(p)

    return sorted(ports)


def grab_banner(sock: socket.socket, host: str, port: int, banner_timeout: float = 0.6) -> str:
    """Attempt passive banner read first, then protocol-specific active probe."""
    sock.settimeout(banner_timeout)
    raw = b""
    try:
        probe = probe_payload_for_port(port, host)
        if probe:
            sock.sendall(probe)
            raw = sock.recv(512)
        else:
            try:
                raw = sock.recv(512)
            except socket.timeout:
                sock.sendall(b"\r\n")
                raw = sock.recv(512)
    except Exception:
        return ""

    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    # Prefer Server header if HTTP response
    for line in lines:
        if line.lower().startswith("server:"):
            return f"{lines[0]} | {line}"[:120]
    return lines[0][:120]


def scan_single_port(host: str, port: int, timeout: float = 0.5, grab: bool = True) -> Optional[PortFinding]:
    start = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                latency = (time.perf_counter() - start) * 1000.0
                banner = grab_banner(sock, host, port, banner_timeout=min(timeout, 0.6)) if grab else ""
                return PortFinding(
                    host=host,
                    port=port,
                    protocol="tcp",
                    state="open",
                    service=identify_service(port),
                    banner=banner,
                    latency_ms=latency,
                    risk_note=get_risk_note(port),
                )
    except OSError:
        return None
    return None


def run_scan(
    targets: Sequence[str],
    ports: Sequence[int],
    max_workers: int = 100,
    timeout: float = 0.5,
    grab_banners: bool = True,
) -> ScanReport:
    """Execute concurrent multi-threaded TCP port scan across targets and ports."""
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()
    findings: List[PortFinding] = []

    work_items = [(host, port) for host in targets for port in ports]
    worker_count = max(1, min(max_workers, len(work_items)))

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [
            pool.submit(scan_single_port, host, port, timeout, grab_banners)
            for host, port in work_items
        ]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                findings.append(result)

    findings.sort(key=lambda f: (f.host, f.port))
    duration = time.perf_counter() - t0
    return ScanReport(
        targets=list(targets),
        ports_scanned_per_host=len(ports),
        started_at=started_at,
        duration_seconds=duration,
        findings=findings,
    )
