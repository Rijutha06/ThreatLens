from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.normalizer import normalize_raw
from app.sigma_engine import evaluate_sigma_rules, load_sigma_rules


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay BOTS v2 sample JSONL through ThreatLens normalizer & Sigma rules.")
    parser.add_argument("--file", default="data/botsv2_sample.jsonl", help="Path to JSONL log sample")
    parser.add_argument("--rules", default="rules", help="Directory containing Sigma YAML rules")
    args = parser.parse_args()

    rules = load_sigma_rules(args.rules)
    lines = Path(args.file).read_text(encoding="utf-8").splitlines()

    matched = 0
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        payload = json.loads(line)
        event = normalize_raw(payload)
        hits = evaluate_sigma_rules(event, rules)
        print(f"[{idx}] host={event.host} src={event.source_type} dst_ip={event.dst_ip} domain={event.domain} hits={len(hits)}")
        for hit in hits:
            matched += 1
            print(f"     -> {hit['rule_id']} ({hit['level']}): {hit['title']} tags={hit['mitre_tags']}")

    print(f"Summary: processed={len(lines)} total_rule_hits={matched}")


if __name__ == "__main__":
    main()