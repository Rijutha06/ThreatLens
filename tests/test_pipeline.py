from __future__ import annotations

import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
for candidate in (ROOT, ROOT / "backend"):
    if (candidate / "app").exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))
        break

from app.main import CASES, ENGINE, app  # noqa: E402

client = TestClient(app)


def setup_function() -> None:
    ENGINE.iocs.clear()
    ENGINE.alerts.clear()
    ENGINE._key_history.clear()
    CASES.clear()


def test_ingest_batch_normalizes_evaluates_sigma_and_correlates() -> None:
    sample_path = ROOT / "data" / "botsv2_sample.jsonl"
    events = [json.loads(line) for line in sample_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    sync_resp = client.post(
        "/api/cti/sync",
        json={"indicators": [{"type": "ip", "value": "45.77.65.211", "confidence": 85, "source": "otx"}]},
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["synced_count"] == 1

    ingest_resp = client.post("/api/ingest/batch", json={"events": events})
    assert ingest_resp.status_code == 200
    body = ingest_resp.json()
    assert body["ingested_count"] == 3
    assert body["alerts_generated"] == 2

    alerts = client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 2
    techniques = {m["technique_id"] for a in alerts for m in a["mitre_attack"]}
    assert "T1059.001" in techniques
    assert "T1071" in techniques
    assert alerts[-1]["burst_count"] >= 2
    assert alerts[-1]["severity"] in {"high", "critical"}

    blocklist = client.get("/api/blocklist").json()
    assert "45.77.65.211" in blocklist["ips"]


def test_case_lifecycle_and_404() -> None:
    created = client.post(
        "/api/cases",
        json={"title": "Investigate WKSTN-04 beacon", "severity": "high", "alert_ids": ["ALT-1"]},
    )
    assert created.status_code == 200
    case_id = created.json()["id"]

    patched = client.patch(
        f"/api/cases/{case_id}",
        json={"status": "investigating", "assignee": "analyst-1", "note": "Isolated host"},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "investigating"
    assert patched.json()["notes"] == ["Isolated host"]

    missing = client.patch("/api/cases/CASE-MISSING", json={"status": "closed"})
    assert missing.status_code == 404