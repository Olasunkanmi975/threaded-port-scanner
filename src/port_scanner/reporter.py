"""Structured terminal, JSON, and CSV reporting for port scan audits."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .scanner import ScanReport


def render_terminal_report(report: ScanReport) -> str:
    lines = [
        "=" * 92,
        " Multi-Threaded Port Scanner & Banner Grabber — Abubakar O. Kamarudeen",
        f" Started : {report.started_at}",
        f" Targets : {', '.join(report.targets[:5])}{'...' if len(report.targets) > 5 else ''} ({len(report.targets)} host(s))",
        f" Scope   : {report.ports_scanned_per_host} TCP port(s)/host | Elapsed: {report.duration_seconds:.2f}s",
        "=" * 92,
    ]

    if not report.findings:
        lines.append("[*] No open TCP ports discovered within the specified range.")
    else:
        lines.append(f"{'HOST':16s} {'PORT':9s} {'SERVICE':12s} {'LATENCY':9s} BANNER")
        lines.append("-" * 92)
        for item in report.findings:
            banner = item.banner if item.banner else "(no banner)"
            lines.append(
                f"{item.host:16s} {f'{item.port}/tcp':9s} {item.service:12s} {f'{item.latency_ms:.1f}ms':9s} {banner}"
            )
            lines.append(f"    -> Note: {item.risk_note}")

    lines.append("-" * 92)
    lines.append(f"[*] Audit complete. Open ports discovered: {len(report.findings)}")
    return "\n".join(lines)


def export_json(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def export_csv(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["host", "port", "protocol", "state", "service", "latency_ms", "banner", "risk_note"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for finding in report.findings:
            writer.writerow(finding.to_dict())
    return path
