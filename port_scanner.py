#!/usr/bin/env python3
"""Executable entrypoint for Multi-Threaded Port Scanner & Banner Grabber."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from port_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
