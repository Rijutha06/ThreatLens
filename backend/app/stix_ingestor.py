from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import urlparse
import httpx

_IPV4_RE = re.compile(r"\[?ipv4-addr:value\s*=\s*'([^']+)'\]?", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\[?domain-name:value\s*=\s*'([^']+)'\]?", re.IGNORECASE)
_SHA256_RE = re.compile(r"\[?file:hashes\.'?(?:SHA-256|SHA256)'?\s*=\s*'([^']+)'\]?", re.IGNORECASE)


@dataclass
class ParsedIndicator:
    type: str
    value: str
    confidence: int
    source: str
    stix_id: str | None = None


def parse_stix_pattern(pattern: str) -> tuple[str, str] | None:
    if not pattern:
        return None
    for regex, ioc_type in ((_IPV4_RE, "ip"), (_DOMAIN_RE, "domain"), (_SHA256_RE, "sha256")):
        match = regex.search(pattern)
        if match:
            return ioc_type, match.group(1).strip().lower()
    return None


def parse_stix_bundle(bundle: dict[str, Any], default_source: str = "stix21") -> list[ParsedIndicator]:
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return []

    parsed: list[ParsedIndicator] = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        extracted = parse_stix_pattern(pattern)
        if not extracted:
            continue
        ioc_type, value = extracted
        confidence = int(obj.get("confidence", 75))
        labels = obj.get("labels") or []
        source = str(labels[0]) if labels else default_source
        parsed.append(
            ParsedIndicator(
                type=ioc_type,
                value=value,
                confidence=max(0, min(100, confidence)),
                source=source,
                stix_id=str(obj.get("id")) if obj.get("id") else None,
            )
        )
    return parsed


def parse_misp_attributes(attributes: list[dict[str, Any]], source: str = "misp") -> list[ParsedIndicator]:
    type_map = {
        "ip-dst": "ip",
        "ip-src": "ip",
        "domain": "domain",
        "hostname": "domain",
        "sha256": "sha256",
    }
    parsed: list[ParsedIndicator] = []
    for attr in attributes:
        misp_type = str(attr.get("type") or "").lower()
        ioc_type = type_map.get(misp_type)
        raw_val = str(attr.get("value") or "").strip().lower()
        if not ioc_type or not raw_val:
            continue
        if misp_type == "hostname" and "://" in raw_val:
            raw_val = (urlparse(raw_val).hostname or raw_val).lower()
        confidence = 85 if attr.get("to_ids", True) else 50
        parsed.append(
            ParsedIndicator(
                type=ioc_type,
                value=raw_val,
                confidence=confidence,
                source=source,
                stix_id=f"indicator--misp-{attr.get('uuid')}" if attr.get("uuid") else None,
            )
        )
    return parsed


def fetch_otx_pulses_stix(
    api_key: str,
    base_url: str = "https://otx.alienvault.com/api/v1/pulses/subscribed",
    limit: int = 10,
    timeout_s: float = 10.0,
) -> list[ParsedIndicator]:
    headers = {"X-OTX-API-KEY": api_key}
    params = {"limit": limit}
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.get(base_url, headers=headers, params=params)
        resp.raise_for_status()
        data = resp.json()

    results = data.get("results") if isinstance(data, dict) else []
    indicators: list[ParsedIndicator] = []
    for pulse in results or []:
        pulse_id = str(pulse.get("id") or "otx")
        for ind in pulse.get("indicators") or []:
            ind_type = str(ind.get("type") or "").upper()
            val = str(ind.get("indicator") or "").strip().lower()
            if not val:
                continue
            if ind_type in {"IPV4", "IPv4"}:
                mapped = "ip"
            elif ind_type in {"DOMAIN", "HOSTNAME"}:
                mapped = "domain"
            elif ind_type in {"FILEHASH-SHA256", "SHA256"}:
                mapped = "sha256"
            else:
                continue
            indicators.append(
                ParsedIndicator(
                    type=mapped,
                    value=val,
                    confidence=80,
                    source="otx",
                    stix_id=f"indicator--otx-{pulse_id}-{ind.get('id', '')}".rstrip("-"),
                )
            )
    return indicators


def fetch_misp_stix_bundle(
    misp_url: str,
    api_key: str,
    verify_tls: bool = True,
    timeout_s: float = 10.0,
) -> list[ParsedIndicator]:
    endpoint = f"{misp_url.rstrip('/')}/attributes/restSearch"
    headers = {
        "Authorization": api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {"returnFormat": "json", "to_ids": True, "limit": 200}
    with httpx.Client(timeout=timeout_s, verify=verify_tls) as client:
        resp = client.post(endpoint, headers=headers, json=payload)
        resp.raise_for_status()
        body = resp.json()

    attrs = (body.get("response") or {}).get("Attribute") or []
    return parse_misp_attributes(attrs, source="misp")