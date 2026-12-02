"""Test configuration for vcpe-monitoring.

The tests run without the container image: optional runtime dependencies that are not
needed by the code under test (fastapi, scapy, influxdb_client) are stubbed per test.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
