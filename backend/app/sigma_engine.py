from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import yaml

from .normalizer import NormalizedEvent


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    level: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    mitre_tags: list[str]
    source_path: str


def _flatten_event(event: NormalizedEvent) -> dict[str, str]:
    data: dict[str, Any] = {
        "source_type": event.source_type,
        "host": event.host,
        "src_ip": event.src_ip or "",
        "dst_ip": event.dst_ip or "",
        "domain": event.domain or "",
        "file_hash": event.file_hash or "",
        "event_code": event.event_code or "",
        "process_name": event.process_name or "",
        "command_line": event.command_line or "",
    }
    for k, v in event.raw.items():
        if k not in data and isinstance(v, (str, int, float, bool)):
            data[k] = str(v)
    return {k: str(v).lower() for k, v in data.items()}


def _match_field_spec(expected: Any, actual: str) -> bool:
    candidates = expected if isinstance(expected, list) else [expected]
    for item in candidates:
        needle = str(item).lower()
        if needle.startswith("*") and needle.endswith("*") and len(needle) > 2:
            if needle[1:-1] in actual:
                return True
        elif needle.startswith("*"):
            if actual.endswith(needle[1:]):
                return True
        elif needle.endswith("*"):
            if actual.startswith(needle[:-1]):
                return True
        elif actual == needle:
            return True
    return False


def _match_selection(selection: dict[str, Any], flat: dict[str, str]) -> bool:
    for field_expr, expected in selection.items():
        base_field = field_expr.split("|", 1)[0]
        actual = flat.get(base_field, "")
        if not _match_field_spec(expected, actual):
            return False
    return True


def load_sigma_rules(rules_dir: str | Path) -> list[SigmaRule]:
    root = Path(rules_dir)
    if not root.exists():
        return []
    rules: list[SigmaRule] = []
    for path in sorted(root.glob("*.yml")) + sorted(root.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict) or "detection" not in doc:
            continue
        tags = [str(t) for t in (doc.get("tags") or [])]
        rules.append(
            SigmaRule(
                rule_id=str(doc.get("id") or path.stem),
                title=str(doc.get("title") or path.stem),
                level=str(doc.get("level") or "medium").lower(),
                logsource=dict(doc.get("logsource") or {}),
                detection=dict(doc.get("detection") or {}),
                mitre_tags=[t for t in tags if t.startswith("attack.")],
                source_path=str(path),
            )
        )
    return rules


def evaluate_sigma_rules(event: NormalizedEvent, rules: list[SigmaRule]) -> list[dict[str, Any]]:
    flat = _flatten_event(event)
    matches: list[dict[str, Any]] = []
    for rule in rules:
        detection = rule.detection
        condition = str(detection.get("condition") or "selection").strip().lower()
        selection = detection.get("selection")
        filter_block = detection.get("filter")
        if not isinstance(selection, dict):
            continue
        sel_hit = _match_selection(selection, flat)
        flt_hit = _match_selection(filter_block, flat) if isinstance(filter_block, dict) else False
        triggered = (sel_hit and not flt_hit) if "not filter" in condition else sel_hit
        if triggered:
            matches.append(
                {
                    "rule_id": rule.rule_id,
                    "title": rule.title,
                    "level": rule.level,
                    "mitre_tags": rule.mitre_tags,
                }
            )
    return matches