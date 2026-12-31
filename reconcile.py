"""Merge two different event schemas without forwarding raw event payloads."""
import json
from collections import defaultdict
from pathlib import Path

from policy import ORDER, priority


def normalized(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing identifier")
    return value.strip().casefold()


def review(snapshot):
    seen = defaultdict(set)
    rejected = 0
    for source, device, issue in [
        ("endpoint", "device", "issue"), ("inventory", "asset", "finding")
    ]:
        for event in snapshot[source]:
            if not isinstance(event, dict):
                rejected += 1
                continue
            try:
                key = normalized(event.get(device)), normalized(event.get(issue)).upper()
            except ValueError:
                rejected += 1
                continue
            seen[key].add(source)

    queue = []
    for (asset, finding), sources in seen.items():
        rank = priority(snapshot["signals"].get(finding))
        queue.append(dict(asset=asset, finding=finding, sources=sorted(sources), action=rank))
    queue.sort(key=lambda row: (ORDER.index(row["action"]), row["asset"], row["finding"]))
    return {"queue": queue, "rejected": rejected}


if __name__ == "__main__":
    data = json.loads(Path(__file__).with_name("events.json").read_text())
    print(json.dumps(review(data), indent=2))
