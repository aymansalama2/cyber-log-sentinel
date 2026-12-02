"""Offline authentication-log triage helpers."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable


def parse_time(value: str) -> datetime:
    """Parse an ISO timestamp and normalize it to UTC."""
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[dict]:
    events: list[dict] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_number}: invalid JSON") from exc
        for field in ("timestamp", "source_ip", "username", "event"):
            if field not in item:
                raise ValueError(f"line {line_number}: missing {field}")
        item["_time"] = parse_time(item["timestamp"])
        item["success"] = bool(item.get("success", False))
        events.append(item)
    return sorted(events, key=lambda event: event["_time"])


def analyze(events: Iterable[dict], threshold: int = 5, window_minutes: int = 10) -> list[dict]:
    """Return deterministic findings without making network or system changes."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    window = timedelta(minutes=window_minutes)
    failures: dict[str, deque[dict]] = defaultdict(deque)
    findings: list[dict] = []
    for event in sorted(events, key=lambda item: item["_time"]):
        source = event["source_ip"]
        queue = failures[source]
        while queue and event["_time"] - queue[0]["_time"] > window:
            queue.popleft()
        if event.get("success"):
            if len(queue) >= threshold:
                findings.append({
                    "type": "success_after_failures",
                    "source_ip": source,
                    "username": event["username"],
                    "timestamp": event["timestamp"],
                    "failed_attempts": len(queue),
                })
            queue.clear()
        else:
            queue.append(event)
            if len(queue) == threshold:
                findings.append({
                    "type": "brute_force_threshold",
                    "source_ip": source,
                    "timestamp": event["timestamp"],
                    "failed_attempts": len(queue),
                    "window_minutes": window_minutes,
                })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=10, dest="window_minutes")
    args = parser.parse_args()
    findings = analyze(load_events(args.path), args.threshold, args.window_minutes)
    print(json.dumps(findings, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
