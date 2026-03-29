from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from app.engine.schemas import DetectionRequest
from app.engine.service import CloudAnomalyDetectionService


def _load_payload(path: Path) -> tuple[list[dict[str, Any] | str], list[dict[str, Any]]]:
    text = path.read_text(encoding="utf-8-sig")
    suffix = path.suffix.lower()
    if suffix == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict):
            logs = payload.get("logs", [])
            metrics = payload.get("metrics", [])
        elif isinstance(payload, list):
            logs = payload
            metrics = []
        else:
            raise ValueError("Input JSON must be an array or object with logs/metrics.")
        return logs, metrics
    if suffix == ".ndjson":
        logs: list[dict[str, Any] | str] = []
        metrics: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, dict) and any(key in item for key in ("cpu", "cpu_pct", "memory_pct", "request_rate")):
                metrics.append(item)
            else:
                logs.append(item)
        return logs, metrics

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines, []


def _save_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anomaly-detector",
        description="Cloud workload anomaly detection CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    detect = sub.add_parser("detect", help="Detect anomalies from a local file")
    detect.add_argument("--input", required=True, help="Path to input file (json or log)")
    detect.add_argument("--source", default="cli-detect", help="Source label")
    detect.add_argument("--output", default=None, help="Optional output JSON path")

    feedback = sub.add_parser("feedback", help="Mark an alert signature as false positive")
    feedback.add_argument("--alert-id", required=True, help="Alert ID")
    feedback.add_argument("--signature", default=None, help="Optional custom signature")

    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    service = CloudAnomalyDetectionService()

    if args.command == "detect":
        logs, metrics = _load_payload(Path(args.input))
        result = service.detect(DetectionRequest(source=args.source, logs=logs, metrics=metrics))
        payload = result.model_dump(mode="json")
        if args.output:
            _save_json(Path(args.output), payload)
        else:
            print(json.dumps(payload, indent=2))
        return 0

    if args.command == "feedback":
        payload = service.mark_false_positive(alert_id=args.alert_id, signature=args.signature)
        print(json.dumps(payload, indent=2))
        return 0

    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
