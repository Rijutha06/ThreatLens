from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field

SourceType = Literal["sysmon", "wazuh", "firewall", "proxy", "botsv2"]


class NormalizedEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_type: SourceType
    host: str = "unknown"
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    file_hash: str | None = None
    event_code: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def normalize_raw(payload: dict[str, Any]) -> NormalizedEvent:
    raw_source = str(payload.get("source_type") or payload.get("sourcetype") or "botsv2").lower()
    if "sysmon" in raw_source:
        source_type: SourceType = "sysmon"
    elif "wazuh" in raw_source:
        source_type = "wazuh"
    elif "firewall" in raw_source or "pan" in raw_source or "suricata" in raw_source:
        source_type = "firewall"
    elif "proxy" in raw_source or "http" in raw_source:
        source_type = "proxy"
    else:
        source_type = "botsv2"

    host = str(
        payload.get("Computer")
        or payload.get("host")
        or payload.get("agent_name")
        or "endpoint-01"
    )
    src_ip = payload.get("SourceIp") or payload.get("src_ip") or payload.get("client_ip")
    dst_ip = payload.get("DestinationIp") or payload.get("dst_ip") or payload.get("dest_ip")
    domain = (
        payload.get("QueryName")
        or payload.get("domain")
        or payload.get("site")
        or payload.get("url_domain")
    )
    file_hash = (
        payload.get("sha256")
        or payload.get("file_hash")
        or payload.get("Hashes")
        or payload.get("md5")
    )
    event_code = payload.get("EventID") or payload.get("event_code") or payload.get("rule_id")
    process_name = (
        payload.get("Image")
        or payload.get("process_name")
        or payload.get("ProcessName")
    )
    command_line = payload.get("CommandLine") or payload.get("command_line")

    return NormalizedEvent(
        timestamp=_parse_timestamp(payload.get("timestamp") or payload.get("_time")),
        source_type=source_type,
        host=host,
        src_ip=str(src_ip) if src_ip else None,
        dst_ip=str(dst_ip) if dst_ip else None,
        domain=str(domain) if domain else None,
        file_hash=str(file_hash) if file_hash else None,
        event_code=str(event_code) if event_code is not None else None,
        process_name=str(process_name) if process_name else None,
        command_line=str(command_line) if command_line else None,
        raw=payload,
    )