import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from port_scanner.reporter import export_csv, export_json
from port_scanner.scanner import parse_ports, parse_targets, run_scan


class _BannerServer(threading.Thread):
    def __init__(self, banner: bytes):
        super().__init__(daemon=True)
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self._stop = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
                with conn:
                    conn.sendall(self.banner)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self._stop.set()
        self.sock.close()


class TestPortScanner(unittest.TestCase):
    def test_port_and_cidr_parsers(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(parse_ports("20-22,80"), [20, 21, 22, 80])
        self.assertEqual(len(parse_ports("top1000")), 1000)
        self.assertEqual(parse_targets("192.168.10.0/30"), ["192.168.10.1", "192.168.10.2"])

    def test_cli_exclude_ports_filters_target(self):
        from port_scanner.cli import main as cli_main

        srv = _BannerServer(b"220 test-ftp-banner\r\n")
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jout = Path(tmp) / "excluded.json"
                code = cli_main([
                    "127.0.0.1",
                    "-p", f"{srv.port},{srv.port + 1}",
                    "--exclude-ports", str(srv.port),
                    "--timeout", "0.2",
                    "--json", str(jout),
                ])
                self.assertEqual(code, 0)
                data = json.loads(jout.read_text(encoding="utf-8"))
                self.assertEqual(data["ports_scanned_per_host"], 1)
                self.assertNotIn(srv.port, [f["port"] for f in data["findings"]])
        finally:
            srv.stop()

    def test_concurrent_scan_banner_grab_and_exports(self):
        srv = _BannerServer(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-lab\r\n")
        srv.start()
        try:
            # Scan open mock port alongside closed adjacent ports
            scan_ports = [srv.port, srv.port + 1, srv.port + 2]
            report = run_scan(["127.0.0.1"], scan_ports, max_workers=10, timeout=0.5, grab_banners=True)
            open_ports = [f.port for f in report.findings]
            self.assertIn(srv.port, open_ports)
            finding = next(f for f in report.findings if f.port == srv.port)
            self.assertIn("OpenSSH_9.6p1", finding.banner)

            with tempfile.TemporaryDirectory() as tmp:
                jpath = export_json(report, Path(tmp) / "audit.json")
                cpath = export_csv(report, Path(tmp) / "audit.csv")
                parsed = json.loads(jpath.read_text(encoding="utf-8"))
                self.assertEqual(parsed["open_ports_found"], len(report.findings))
                self.assertIn("OpenSSH_9.6p1", cpath.read_text(encoding="utf-8"))
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
