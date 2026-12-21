from __future__ import annotations

import json
import os
from typing import Any
import httpx

INDEX_MAPPINGS: dict[str, dict[str, Any]] = {
    "threatlens-events": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "timestamp": {"type": "date"},
                "source_type": {"type": "keyword"},
                "host": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "dst_ip": {"type": "ip"},
                "domain": {"type": "keyword"},
                "file_hash": {"type": "keyword"},
                "event_code": {"type": "keyword"},
                "process_name": {"type": "keyword"},
                "command_line": {"type": "text"},
            }
        },
    },
    "threatlens-alerts": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "id": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "host": {"type": "keyword"},
                "source_type": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "dst_ip": {"type": "ip"},
                "domain": {"type": "keyword"},
                "correlation_key": {"type": "keyword"},
                "burst_count": {"type": "integer"},
                "severity": {"type": "keyword"},
                "confidence_score": {"type": "integer"},
            }
        },
    },
    "threatlens-iocs": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "id": {"type": "keyword"},
                "type": {"type": "keyword"},
                "value": {"type": "keyword"},
                "confidence": {"type": "integer"},
                "source": {"type": "keyword"},
                "stix_id": {"type": "keyword"},
            }
        },
    },
    "threatlens-cases": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "id": {"type": "keyword"},
                "title": {"type": "text"},
                "severity": {"type": "keyword"},
                "status": {"type": "keyword"},
                "assignee": {"type": "keyword"},
                "alert_ids": {"type": "keyword"},
            }
        },
    },
}


class OpenSearchStore:
    def __init__(self, url: str | None = None, timeout_s: float = 3.0) -> None:
        self.url = (url or os.getenv("OPENSEARCH_URL", "http://opensearch:9200")).rstrip("/")
        self.timeout_s = timeout_s
        self.enabled = False

    def ensure_indices(self) -> dict[str, bool]:
        statuses: dict[str, bool] = {}
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                for index_name, body in INDEX_MAPPINGS.items():
                    head = client.head(f"{self.url}/{index_name}")
                    if head.status_code == 404:
                        put = client.put(f"{self.url}/{index_name}", json=body)
                        statuses[index_name] = put.status_code in (200, 201)
                    else:
                        statuses[index_name] = head.status_code == 200
            self.enabled = all(statuses.values()) if statuses else False
        except httpx.HTTPError:
            self.enabled = False
        return statuses

    def index_doc(self, index_name: str, doc_id: str, doc: dict[str, Any]) -> bool:
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                resp = client.put(f"{self.url}/{index_name}/_doc/{doc_id}", json=doc)
                ok = resp.status_code in (200, 201)
                if ok:
                    self.enabled = True
                return ok
        except httpx.HTTPError:
            self.enabled = False
            return False

    def bulk_index(self, index_name: str, docs: list[tuple[str, dict[str, Any]]]) -> int:
        if not docs:
            return 0
        lines: list[str] = []
        for doc_id, doc in docs:
            lines.append(json.dumps({"index": {"_index": index_name, "_id": doc_id}}))
            lines.append(json.dumps(doc, default=str))
        payload = "\n".join(lines) + "\n"
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                resp = client.post(
                    f"{self.url}/_bulk",
                    content=payload,
                    headers={"Content-Type": "application/x-ndjson"},
                )
                if resp.status_code in (200, 201):
                    body = resp.json()
                    self.enabled = True
                    return sum(1 for item in body.get("items", []) if not (item.get("index") or {}).get("error"))
        except httpx.HTTPError:
            self.enabled = False
        return 0