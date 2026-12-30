
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .normalizer import NormalizedEvent


MITRE_LOOKUP: dict[str, dict[str, str]] = {
    "attack.t1059.001": {
        "technique_id": "T1059.001",
        "tactic": "Execution",
        "actor_hint": "UNC-Lab-Script",
    },
    "attack.t1071.001": {
        "technique_id": "T1071.001",
        "tactic": "Command and Control",
        "actor_hint": "Cobalt-Sim",
    },
}


SEVERITY_BASE: dict[str, int] = {
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 90,
}


class CorrelationEngine:
    def __init__(
        self,
        window_minutes: int = 10,
        burst_threshold: int = 2,
    ) -> None:
        self.window = timedelta(minutes=window_minutes)
        self.burst_threshold = burst_threshold
        self.iocs: dict[str, dict[str, Any]] = {}
        self.alerts: list[dict[str, Any]] = []
        self._key_history: dict[
            tuple[str, str], list[datetime]
        ] = defaultdict(list)

    def upsert_ioc(
        self,
        ioc_type: str,
        value: str,
        confidence: int = 75,
        source: str = "otx",
        stix_id: str | None = None,
    ) -> dict[str, Any]:

        norm_type = ioc_type.lower()
        norm_val = value.strip().lower()
        key = f"{norm_type}:{norm_val}"

        record = {
            "id": key,
            "type": norm_type,
            "value": norm_val,
            "confidence": max(0, min(100, confidence)),
            "source": source,
            "stix_id": stix_id or f"indicator--{uuid4()}",
        }

        self.iocs[key] = record
        return record

    def _match_iocs(
        self,
        event: NormalizedEvent,
    ) -> list[dict[str, Any]]:

        candidates: list[str] = []

        if event.src_ip:
            candidates.append(
                f"ip:{event.src_ip.strip().lower()}"
            )

        if event.dst_ip:
            candidates.append(
                f"ip:{event.dst_ip.strip().lower()}"
            )

        if event.domain:
            dom = event.domain.strip().lower()
            candidates.append(f"domain:{dom}")

            parts = dom.split(".")
            for i in range(1, len(parts) - 1):
                candidates.append(
                    f"domain:{'.'.join(parts[i:])}"
                )

        if event.file_hash:
            candidates.append(
                f"sha256:{event.file_hash.strip().lower()}"
            )

        hits: list[dict[str, Any]] = []
        seen: set[str] = set()

        for key in candidates:
            if key in self.iocs and key not in seen:
                seen.add(key)
                hits.append(self.iocs[key])

        return hits

    def _enrich_mitre(
        self,
        sigma_hits: list[dict[str, Any]],
        ioc_hits: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:

        techniques: list[dict[str, Any]] = []
        seen: set[str] = set()

        for hit in sigma_hits:
            for tag in hit.get("mitre_tags") or []:
                meta = MITRE_LOOKUP.get(tag.lower())

                if meta and meta["technique_id"] not in seen:
                    seen.add(meta["technique_id"])
                    techniques.append(meta)

        if ioc_hits and "T1071" not in seen:
            techniques.append(
                {
                    "technique_id": "T1071",
                    "tactic": "Command and Control",
                    "actor_hint": ioc_hits[0]["source"],
                }
            )

        return techniques

    def process_event(
        self,
        event: NormalizedEvent,
        sigma_hits: list[dict[str, Any]],
    ) -> dict[str, Any] | None:

        # Match incoming event against known threat indicators.
        ioc_hits = self._match_iocs(event)

        if not sigma_hits and not ioc_hits:
            return None

        # Normalize timestamp to UTC.
        ts = (
            event.timestamp.astimezone(timezone.utc)
            if event.timestamp.tzinfo
            else event.timestamp.replace(tzinfo=timezone.utc)
        )

        # Correlation key identifies activity from the same host and IP.
        corr_key = (
            event.host,
            event.src_ip or event.dst_ip or "none",
        )

        recent = [
            t
            for t in self._key_history[corr_key]
            if ts - t <= self.window
        ]

        recent.append(ts)
        self._key_history[corr_key] = recent

        burst_count = len(recent)

        # ---------------------------------------
        # STRUCTURED RISK SCORING
        # ---------------------------------------

        levels = [
            hit.get("level", "medium")
            for hit in sigma_hits
        ]

        base_level = (
            "critical"
            if "critical" in levels
            else (
                "high"
                if "high" in levels
                else "medium"
            )
        )

        # Base score from Sigma severity.
        base_score = SEVERITY_BASE.get(base_level, 50)

        # Bonus based on threat intelligence confidence.
        ioc_bonus = 0

        if ioc_hits:
            max_conf = max(
                indicator["confidence"]
                for indicator in ioc_hits
            )

            ioc_bonus = int(max_conf * 0.2)

        # Bonus for repeated activity within the correlation window.
        burst_bonus = (
            15
            if burst_count >= self.burst_threshold
            else 0
        )

        # Calculate final score.
        score = min(
            100,
            base_score + ioc_bonus + burst_bonus,
        )

        # Determine final risk level.
        severity = (
            "critical"
            if score >= 85
            else (
                "high"
                if score >= 65
                else (
                    "medium"
                    if score >= 40
                    else "low"
                )
            )
        )

        # Detailed explanation of the risk score.
        risk_breakdown = {
            "base_score": base_score,
            "ioc_bonus": ioc_bonus,
            "burst_bonus": burst_bonus,
            "final_score": score,
            "risk_level": severity,
        }

        # ---------------------------------------
        # MITRE ATT&CK ENRICHMENT
        # ---------------------------------------

        mitre = self._enrich_mitre(
            sigma_hits,
            ioc_hits,
        )

        # ---------------------------------------
        # CREATE ALERT
        # ---------------------------------------

        alert = {
            "id": f"ALT-{uuid4().hex[:8].upper()}",
            "timestamp": ts.isoformat(),
            "host": event.host,
            "source_type": event.source_type,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "domain": event.domain,
            "correlation_key": (
                f"{corr_key[0]}|{corr_key[1]}"
            ),
            "burst_count": burst_count,
            "severity": severity,

            # Existing field retained for compatibility.
            "confidence_score": score,

            # New structured risk assessment.
            "risk_breakdown": risk_breakdown,

            "sigma_hits": sigma_hits,
            "ioc_hits": ioc_hits,
            "mitre_attack": mitre,
        }

        self.alerts.append(alert)

        return alert
