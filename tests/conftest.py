"""Shared test fixtures."""

import json
import os
import tempfile

import pytest

from beacon_hunter.ingest.base import Event, parse_ts


@pytest.fixture
def sample_events():
    """A set of synthetic beacon-like events: periodic every 60s to an unknown host."""
    from datetime import datetime, timedelta, timezone

    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(20):
        events.append(
            Event(
                ts=base + timedelta(seconds=i * 60),
                src_ip="10.0.0.5",
                dst="evil.example.com",
                dst_port=443,
                proto="tcp",
                bytes_sent=120,
                bytes_received=80,
                user_agent="python-requests/2.31",
                source="test",
            )
        )
    # Add some normal traffic
    for i in range(5):
        events.append(
            Event(
                ts=base + timedelta(seconds=i * 300),
                src_ip="10.0.0.5",
                dst="www.google.com",
                dst_port=443,
                proto="tcp",
                bytes_sent=5000,
                bytes_received=20000,
                user_agent="Mozilla/5.0",
                source="test",
            )
        )
    return events


@pytest.fixture
def tmp_dir():
    d = tempfile.mkdtemp()
    yield d
    # cleanup
    for root, dirs, files in os.walk(d, topdown=False):
        for f in files:
            os.remove(os.path.join(root, f))
        for dd in dirs:
            os.rmdir(os.path.join(root, dd))
    os.rmdir(d)
