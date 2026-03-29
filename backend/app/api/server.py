from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.engine.schemas import DetectionRequest, DetectionResponse
from app.engine.service import CloudAnomalyDetectionService


app = FastAPI(
    title="Cloud Workload Anomaly Detection API",
    version="2.0.0",
)

service = CloudAnomalyDetectionService()


class LegacyAnalyzeRequest(BaseModel):
    source: str = "api"
    logs: list[dict[str, Any] | str]
    tags: dict[str, str] = Field(default_factory=dict)


class StreamMetricsRequest(BaseModel):
    source: str = "metrics-api"
    metrics: list[dict[str, Any]]
    tags: dict[str, str] = Field(default_factory=dict)


class FeedbackRequest(BaseModel):
    alert_id: str
    signature: str | None = None


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "engine": "cloud-workload-anomaly-detection",
        "stream_queue_size": service.stream.size(),
        "vectors": ["identity-isolation-forest", "resource-vae", "sequence-transformer"],
    }


@app.post("/detect", response_model=DetectionResponse)
def detect(request: DetectionRequest) -> DetectionResponse:
    try:
        return service.detect(request)
    except Exception as error:  # pragma: no cover - runtime guard
        raise HTTPException(status_code=500, detail=f"Internal error: {error}") from error


@app.post("/analyze", response_model=DetectionResponse)
def analyze_legacy(request: LegacyAnalyzeRequest) -> DetectionResponse:
    try:
        wrapped = DetectionRequest(source=request.source, logs=request.logs, metrics=[], tags=request.tags)
        return service.detect(wrapped)
    except Exception as error:  # pragma: no cover - runtime guard
        raise HTTPException(status_code=500, detail=f"Internal error: {error}") from error


@app.post("/ingest/logs", response_model=DetectionResponse)
def ingest_logs(request: LegacyAnalyzeRequest) -> DetectionResponse:
    return analyze_legacy(request)


@app.post("/ingest/metrics", response_model=DetectionResponse)
def ingest_metrics(request: StreamMetricsRequest) -> DetectionResponse:
    try:
        wrapped = DetectionRequest(source=request.source, logs=[], metrics=request.metrics, tags=request.tags)
        return service.detect(wrapped)
    except Exception as error:  # pragma: no cover - runtime guard
        raise HTTPException(status_code=500, detail=f"Internal error: {error}") from error


def _parse_upload(filename: str, payload: bytes) -> tuple[list[dict[str, Any] | str], list[dict[str, Any]]]:
    suffix = Path(filename).suffix.lower()
    text = payload.decode("utf-8", errors="replace")
    logs: list[dict[str, Any] | str] = []
    metrics: list[dict[str, Any]] = []

    if suffix == ".json":
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            logs = parsed.get("logs", [])
            metrics = parsed.get("metrics", [])
        elif isinstance(parsed, list):
            logs = parsed
        else:
            raise ValueError("Uploaded JSON must be an array or object with logs/metrics.")
        return logs, metrics

    if suffix == ".ndjson":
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
    logs = lines
    return logs, metrics


@app.post("/detect/file", response_model=DetectionResponse)
async def detect_file(
    file: UploadFile = File(...),
    source: str | None = None,
) -> DetectionResponse:
    try:
        payload = await file.read()
        logs, metrics = _parse_upload(file.filename or "uploaded.log", payload)
        return service.detect(
            DetectionRequest(
                source=source or Path(file.filename or "uploaded").stem,
                logs=logs,
                metrics=metrics,
            )
        )
    except Exception as error:  # pragma: no cover - runtime guard
        raise HTTPException(status_code=400, detail=f"Failed to parse uploaded file: {error}") from error


@app.post("/analyze/file", response_model=DetectionResponse)
async def analyze_file_legacy(
    file: UploadFile = File(...),
    source: str | None = None,
) -> DetectionResponse:
    return await detect_file(file=file, source=source)


@app.post("/feedback/false-positive")
def mark_false_positive(request: FeedbackRequest) -> dict[str, Any]:
    return service.mark_false_positive(alert_id=request.alert_id, signature=request.signature)


def run() -> None:
    import uvicorn

    host = os.getenv("ANOMALY_API_HOST", "0.0.0.0")
    port = int(os.getenv("ANOMALY_API_PORT", "8000"))
    uvicorn.run("app.api.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    run()
