
from __future__ import annotations

from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .correlator import CorrelationEngine
from .normalizer import normalize_raw
from .opensearch_store import OpenSearchStore
from .sigma_engine import evaluate_sigma_rules, load_sigma_rules
from .stix_ingestor import (
    fetch_misp_stix_bundle,
    fetch_otx_pulses_stix,
    parse_misp_attributes,
    parse_stix_bundle,
)

STORE = OpenSearchStore()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    STORE.ensure_indices()
    yield


app = FastAPI(title="ThreatLens API", version="0.5.0", lifespan=lifespan)

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "THREATLENS_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_default_rules = Path(__file__).resolve().parents[1] / "rules"
if not _default_rules.exists():
    _default_rules = Path(__file__).resolve().parents[2] / "rules"

RULES_DIR = Path(os.getenv("THREATLENS_RULES_DIR", _default_rules))
SIGMA_RULES = load_sigma_rules(RULES_DIR)

ENGINE = CorrelationEngine(window_minutes=10, burst_threshold=2)
CASES: dict[str, dict[str, Any]] = {}


class BatchIngestRequest(BaseModel):
    events: list[dict[str, Any]] = Field(default_factory=list)


class CtiIndicatorInput(BaseModel):
    type: str
    value: str
    confidence: int = 75
    source: str = "otx"
    stix_id: str | None = None


class CtiSyncRequest(BaseModel):
    indicators: list[CtiIndicatorInput] = Field(default_factory=list)
    stix_bundle: dict[str, Any] | None = None
    misp_attributes: list[dict[str, Any]] = Field(default_factory=list)
    fetch_otx: bool = False
    fetch_misp: bool = False


class CaseCreate(BaseModel):
    title: str
    severity: str = "medium"
    alert_ids: list[str] = Field(default_factory=list)
    assignee: str | None = None


class CasePatch(BaseModel):
    status: str | None = None
    assignee: str | None = None
    note: str | None = None


def build_attack_chains() -> list[dict[str, Any]]:
    """
    Build dynamic attack chains from existing alerts.

    Alerts are grouped when they share a host and occur
    within the configured 10-minute correlation window.
    Original alerts are not modified.
    """

    sorted_alerts = sorted(
        ENGINE.alerts,
        key=lambda alert: alert.get("timestamp", ""),
    )

    chains: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, Any]]] = {}

    for alert in sorted_alerts:
        host = alert.get("host") or "unknown"
        groups.setdefault(host, []).append(alert)

    for host, host_alerts in groups.items():
        current_group: list[dict[str, Any]] = []

        for alert in host_alerts:
            if not current_group:
                current_group.append(alert)
                continue

            previous_timestamp = current_group[-1].get("timestamp")
            current_timestamp = alert.get("timestamp")

            try:
                from datetime import datetime

                previous_time = datetime.fromisoformat(
                    previous_timestamp.replace("Z", "+00:00")
                )
                current_time = datetime.fromisoformat(
                    current_timestamp.replace("Z", "+00:00")
                )

                difference = (
                    current_time - previous_time
                ).total_seconds()

            except (ValueError, TypeError, AttributeError):
                difference = float("inf")

            if 0 <= difference <= 600:
                current_group.append(alert)
            else:
                if len(current_group) >= 2:
                    chains.append(
                        create_chain(host, current_group)
                    )
                current_group = [alert]

        if len(current_group) >= 2:
            chains.append(create_chain(host, current_group))

    return chains


def create_chain(
    host: str,
    alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Create an attack-chain summary from related alerts."""

    techniques: dict[str, dict[str, Any]] = {}

    for alert in alerts:
        for technique in alert.get("mitre_attack", []):
            technique_id = technique.get("technique_id")

            if technique_id:
                techniques[technique_id] = technique

    risk_scores = [
        alert.get("risk_breakdown", {}).get(
            "final_score",
            alert.get("confidence_score", 0),
        )
        for alert in alerts
    ]

    maximum_risk = max(risk_scores, default=0)

    severity = (
        "critical"
        if maximum_risk >= 85
        else "high"
        if maximum_risk >= 65
        else "medium"
        if maximum_risk >= 40
        else "low"
    )

    alert_ids = [alert["id"] for alert in alerts]

    return {
        "id": f"CHAIN-{uuid4().hex[:8].upper()}",
        "host": host,
        "alert_count": len(alerts),
        "alert_ids": alert_ids,
        "severity": severity,
        "risk_score": maximum_risk,
        "first_seen": alerts[0].get("timestamp"),
        "last_seen": alerts[-1].get("timestamp"),
        "techniques": list(techniques.values()),
        "alerts": alerts,
        "title": f"Suspicious activity detected on {host}",
    }


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "rules_loaded": len(SIGMA_RULES),
        "iocs": len(ENGINE.iocs),
        "alerts": len(ENGINE.alerts),
        "cases": len(CASES),
        "opensearch_enabled": STORE.enabled,
    }


# --------------------------------------------------
# SIGMA DETECTION RULES EXPLORER
# --------------------------------------------------

@app.get("/api/rules")
def list_sigma_rules(
    severity: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    """
    Return loaded Sigma detection rules.

    Optional filters:
    - severity: critical, high, medium, low
    - search: rule title, rule ID or MITRE tag
    """

    rules = []

    for rule in SIGMA_RULES:
        rule_data = {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "level": rule.level,
            "logsource": rule.logsource,
            "mitre_tags": rule.mitre_tags,
            "detection": rule.detection,
            "source_file": Path(rule.source_path).name,
        }

        rules.append(rule_data)

    if severity:
        rules = [
            rule
            for rule in rules
            if rule["level"].lower() == severity.lower()
        ]

    if search:
        query = search.strip().lower()

        rules = [
            rule
            for rule in rules
            if query in rule["rule_id"].lower()
            or query in rule["title"].lower()
            or any(
                query in tag.lower()
                for tag in rule["mitre_tags"]
            )
        ]

    return {
        "count": len(rules),
        "total_loaded": len(SIGMA_RULES),
        "rules_directory": str(RULES_DIR),
        "rules": rules,
    }


# --------------------------------------------------
# THREAT INTELLIGENCE
# --------------------------------------------------

@app.post("/api/cti/sync")
def sync_cti(payload: CtiSyncRequest) -> dict[str, Any]:
    combined: list[dict[str, Any]] = [
        item.model_dump() for item in payload.indicators
    ]

    if payload.stix_bundle:
        for ind in parse_stix_bundle(
            payload.stix_bundle,
            default_source="stix21",
        ):
            combined.append({
                "type": ind.type,
                "value": ind.value,
                "confidence": ind.confidence,
                "source": ind.source,
                "stix_id": ind.stix_id,
            })

    if payload.misp_attributes:
        for ind in parse_misp_attributes(
            payload.misp_attributes,
            source="misp",
        ):
            combined.append({
                "type": ind.type,
                "value": ind.value,
                "confidence": ind.confidence,
                "source": ind.source,
                "stix_id": ind.stix_id,
            })

    if payload.fetch_otx:
        otx_key = os.getenv("OTX_API_KEY", "")
        if not otx_key:
            raise HTTPException(
                status_code=400,
                detail="OTX_API_KEY not configured",
            )

        for ind in fetch_otx_pulses_stix(otx_key):
            combined.append({
                "type": ind.type,
                "value": ind.value,
                "confidence": ind.confidence,
                "source": ind.source,
                "stix_id": ind.stix_id,
            })

    if payload.fetch_misp:
        misp_url = os.getenv("MISP_URL", "")
        misp_key = os.getenv("MISP_API_KEY", "")

        if not misp_url or not misp_key:
            raise HTTPException(
                status_code=400,
                detail="MISP_URL or MISP_API_KEY not configured",
            )

        for ind in fetch_misp_stix_bundle(misp_url, misp_key):
            combined.append({
                "type": ind.type,
                "value": ind.value,
                "confidence": ind.confidence,
                "source": ind.source,
                "stix_id": ind.stix_id,
            })

    synced = [
        ENGINE.upsert_ioc(
            ioc_type=item["type"],
            value=item["value"],
            confidence=item["confidence"],
            source=item["source"],
            stix_id=item.get("stix_id"),
        )
        for item in combined
    ]

    STORE.bulk_index(
        "threatlens-iocs",
        [(rec["id"], rec) for rec in synced],
    )

    return {
        "synced_count": len(synced),
        "total_iocs": len(ENGINE.iocs),
        "indicators": synced,
    }


# --------------------------------------------------
# EVENT INGESTION
# --------------------------------------------------

@app.post("/api/ingest/batch")
def ingest_batch(payload: BatchIngestRequest) -> dict[str, Any]:
    normalized_events = []
    event_docs: list[tuple[str, dict[str, Any]]] = []
    generated_alerts = []

    for raw in payload.events:
        event = normalize_raw(raw)
        dumped = event.model_dump(mode="json")
        normalized_events.append(dumped)
        event_docs.append((uuid4().hex, dumped))

        sigma_hits = evaluate_sigma_rules(event, SIGMA_RULES)
        alert = ENGINE.process_event(event, sigma_hits)

        if alert is not None:
            generated_alerts.append(alert)

    STORE.bulk_index("threatlens-events", event_docs)

    if generated_alerts:
        STORE.bulk_index(
            "threatlens-alerts",
            [(a["id"], a) for a in generated_alerts],
        )

    return {
        "ingested_count": len(normalized_events),
        "alerts_generated": len(generated_alerts),
        "total_alerts": len(ENGINE.alerts),
        "alerts": generated_alerts,
    }


# --------------------------------------------------
# ALERTS
# --------------------------------------------------

@app.get("/api/alerts")
def list_alerts(
    severity: str | None = None,
    host: str | None = None,
) -> dict[str, Any]:
    items = ENGINE.alerts

    if severity:
        items = [
            a for a in items
            if a["severity"].lower() == severity.lower()
        ]

    if host:
        items = [
            a for a in items
            if a["host"].lower() == host.lower()
        ]

    return {"count": len(items), "alerts": items}


# --------------------------------------------------
# ATTACK CHAIN CORRELATION
# --------------------------------------------------

@app.get("/api/correlation/chains")
def list_attack_chains() -> dict[str, Any]:
    chains = build_attack_chains()

    return {
        "count": len(chains),
        "chains": chains,
    }


# --------------------------------------------------
# INCIDENT CASE MANAGEMENT
# --------------------------------------------------

@app.get("/api/cases")
def list_cases(status: str | None = None) -> dict[str, Any]:
    items = list(CASES.values())

    if status:
        items = [
            c for c in items
            if c["status"].lower() == status.lower()
        ]

    return {"count": len(items), "cases": items}


@app.post("/api/cases")
def create_case(payload: CaseCreate) -> dict[str, Any]:
    case_id = f"CASE-{uuid4().hex[:8].upper()}"

    case = {
        "id": case_id,
        "title": payload.title,
        "severity": payload.severity,
        "status": "open",
        "assignee": payload.assignee,
        "alert_ids": payload.alert_ids,
        "notes": [],
    }

    CASES[case_id] = case
    STORE.index_doc("threatlens-cases", case_id, case)

    return case


@app.patch("/api/cases/{case_id}")
def update_case(
    case_id: str,
    payload: CasePatch,
) -> dict[str, Any]:
    case = CASES.get(case_id)

    if not case:
        raise HTTPException(
            status_code=404,
            detail="Case not found",
        )

    if payload.status:
        case["status"] = payload.status

    if payload.assignee is not None:
        case["assignee"] = payload.assignee

    if payload.note:
        case["notes"].append(payload.note)

    STORE.index_doc("threatlens-cases", case_id, case)

    return case


# --------------------------------------------------
# THREAT INTELLIGENCE BLOCKLIST
# --------------------------------------------------

@app.get("/api/blocklist")
def blocklist() -> dict[str, list[str]]:
    ips = sorted(
        v["value"]
        for v in ENGINE.iocs.values()
        if v["type"] == "ip"
    )

    domains = sorted(
        v["value"]
        for v in ENGINE.iocs.values()
        if v["type"] == "domain"
    )

    return {
        "ips": ips,
        "domains": domains,
    }
