from __future__ import annotations

import json
from pathlib import Path

from app.engine.schemas import DetectionRequest
from app.engine.service import CloudAnomalyDetectionService


DEFAULT_INPUT = Path("data/raw_logs/app/cloud_workload_logs.json")
DEFAULT_OUTPUT = Path("data/parsed_logs/last_run_output.json")


def main() -> None:
    service = CloudAnomalyDetectionService()
    if not DEFAULT_INPUT.exists():
        raise SystemExit(f"Missing sample input file: {DEFAULT_INPUT}")

    payload = json.loads(DEFAULT_INPUT.read_text(encoding="utf-8"))
    logs = payload if isinstance(payload, list) else payload.get("logs", [])
    metrics = [] if isinstance(payload, list) else payload.get("metrics", [])

    result = service.detect(DetectionRequest(source="app-main", logs=logs, metrics=metrics))
    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUTPUT.write_text(
        json.dumps(result.model_dump(mode="json"), indent=2),
        encoding="utf-8",
    )
    print(f"Saved detection result to {DEFAULT_OUTPUT}")


if __name__ == "__main__":
    main()
