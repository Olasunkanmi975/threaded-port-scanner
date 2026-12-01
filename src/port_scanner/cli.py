"""CLI entrypoint for Multi-Threaded Port Scanner & Banner Grabber."""

from __future__ import annotations

import argparse
import sys
from typing import List

from .reporter import export_csv, export_json, render_terminal_report
from .scanner import parse_ports, parse_targets, run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port_scanner",
        description="High-throughput multi-threaded TCP port scanner, service fingerprinter & audit reporter.",
    )
    parser.add_argument("target", help="Target IP, hostname, or IPv4 CIDR subnet (e.g. 127.0.0.1 or 192.168.1.0/28)")
    parser.add_argument(
        "-p",
        "--ports",
        default="common",
        help="Ports to scan: 'common', 'top1000', or range/list like '22,80,443,8000-8100' (default: common)",
    )
    parser.add_argument("-t", "--threads", type=int, default=120, help="Concurrent worker threads (default: 120)")
    parser.add_argument("--exclude-ports", help="Comma-separated ports or ranges to exclude from scan")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket connect timeout in seconds (default: 0.5)")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing for faster discovery")
    parser.add_argument("--json", dest="json_out", help="Write structured JSON audit report to path")
    parser.add_argument("--csv", dest="csv_out", help="Write CSV audit report to path")
    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        targets = parse_targets(args.target)
        ports = parse_ports(args.ports)
        if args.exclude_ports:
            excluded = set(parse_ports(args.exclude_ports))
            ports = [p for p in ports if p not in excluded]
            if not ports:
                raise ValueError("All ports were excluded; nothing left to scan.")
    except Exception as exc:
        print(f"[-] Invalid target or port specification: {exc}", file=sys.stderr)
        return 2

    report = run_scan(
        targets=targets,
        ports=ports,
        max_workers=args.threads,
        timeout=args.timeout,
        grab_banners=not args.no_banner,
    )
    print(render_terminal_report(report))

    if args.json_out:
        export_json(report, args.json_out)
        print(f"[+] JSON report saved to: {args.json_out}")

    if args.csv_out:
        export_csv(report, args.csv_out)
        print(f"[+] CSV report saved to: {args.csv_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
