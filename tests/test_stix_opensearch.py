from __future__ import annotations

from pathlib import Path
import sys

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
for candidate in (ROOT, ROOT / "backend"):
    if (candidate / "app").exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))
        break

from app.main import CASES, ENGINE, STORE, app  # noqa: E402
from app.stix_ingestor import parse_misp_attributes, parse_stix_bundle  # noqa: E402

client = TestClient(app)


def setup_function() -> None:
    ENGINE.iocs.clear()
    ENGINE.alerts.clear()
    ENGINE._key_history.clear()
    CASES.clear()


def test_parse_stix_bundle_and_misp_attributes() -> None:
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--1",
                "pattern": "[ipv4-addr:value = '45.77.65.211']",
                "confidence": 90,
                "labels": ["otx"],
            },
            {
                "type": "indicator",
                "id": "indicator--2",
                "pattern": "[domain-name:value = 'brewertalk-drop.example']",
                "confidence": 80,
            },
        ],
    }
    stix_iocs = parse_stix_bundle(bundle)
    assert len(stix_iocs) == 2
    assert stix_iocs[0].type == "ip"
    assert stix_iocs[1].value == "brewertalk-drop.example"

    misp_iocs = parse_misp_attributes(
        [{"type": "hostname", "value": "https://c2.example.net/gate", "uuid": "abc-1", "to_ids": True}]
    )
    assert len(misp_iocs) == 1
    assert misp_iocs[0].type == "domain"
    assert misp_iocs[0].value == "c2.example.net"


def test_cti_sync_accepts_stix_bundle_and_gracefully_handles_offline_opensearch(monkeypatch) -> None:
    monkeypatch.setattr(STORE, "bulk_index", lambda *args, **kwargs: 0)
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--99",
                "pattern": "[ipv4-addr:value = '198.51.100.44']",
                "confidence": 88,
                "labels": ["stix21"],
            }
        ],
    }
    resp = client.post("/api/cti/sync", json={"stix_bundle": bundle})
    assert resp.status_code == 200
    assert resp.json()["synced_count"] == 1
    assert "198.51.100.44" in client.get("/api/blocklist").json()["ips"]