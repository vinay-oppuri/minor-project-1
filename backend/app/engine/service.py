from __future__ import annotations

from typing import Any

from app.engine.correlation import VotingCorrelator
from app.engine.detectors.identity import IdentityIsolationForestDetector
from app.engine.detectors.resource_vae import ResourceVAEDetector
from app.engine.detectors.sequence_transformer import SequenceTransformerDetector
from app.engine.feedback import FalsePositiveFeedbackStore
from app.engine.features import FeatureExtractor
from app.engine.ingestion import InMemoryStreamBuffer
from app.engine.parsers import CloudLogParser
from app.engine.schemas import (
    AnomalyAlert,
    CloudLogEvent,
    DetectionRequest,
    DetectionResponse,
    ResourceMetricPoint,
    SuppressionConfig,
    VectorResult,
)
from app.engine.suppressor import NoiseSuppressor


class CloudAnomalyDetectionService:
    """Production-focused cloud workload anomaly detection service."""

    def __init__(self, suppression_config: SuppressionConfig | None = None) -> None:
        self.stream = InMemoryStreamBuffer()
        self.parser = CloudLogParser()
        self.features = FeatureExtractor()
        self.suppressor = NoiseSuppressor(config=suppression_config)
        self.feedback = FalsePositiveFeedbackStore()

        self.identity_detector = IdentityIsolationForestDetector()
        self.resource_detector = ResourceVAEDetector()
        self.sequence_detector = SequenceTransformerDetector()
        self.correlator = VotingCorrelator()

    def detect(self, request: DetectionRequest) -> DetectionResponse:
        logs = [self.parser.parse_log(item) for item in request.logs]
        metrics = [self.parser.parse_metric(item) for item in request.metrics]
        return self.detect_parsed(logs=logs, metrics=metrics, source=request.source, tags=request.tags)

    def detect_parsed(
        self,
        logs: list[CloudLogEvent],
        metrics: list[ResourceMetricPoint],
        source: str,
        tags: dict[str, str] | None = None,
    ) -> DetectionResponse:
        tags = tags or {}
        suppressed_events = 0
        latest_identity: VectorResult | None = None
        latest_sequence: VectorResult | None = None
        latest_resource: VectorResult | None = None
        last_log_tags: dict[str, str] = {}
        last_metric_tags: dict[str, str] = {}

        for event in logs:
            suppressed, _reason = self.suppressor.should_suppress(event)
            if suppressed:
                suppressed_events += 1
                continue

            self.stream.ingest(kind="log", payload=event.model_dump(mode="json"), source=source)
            latest_identity = self.identity_detector.evaluate(event)
            self.sequence_detector.observe(event)
            latest_sequence = self.sequence_detector.evaluate_latest([event])
            last_log_tags = self.features.metadata_tags_for_log(event)

        for metric in metrics:
            self.stream.ingest(kind="metric", payload=metric.model_dump(mode="json"), source=source)
            window = self.features.update_metric_windows(metric)
            latest_resource = self.resource_detector.evaluate(metric, window)
            last_metric_tags = self.features.metadata_tags_for_metric(metric)

        vectors = [
            vector
            for vector in [latest_identity, latest_resource, latest_sequence]
            if vector is not None
        ]
        merged_tags = {**last_log_tags, **last_metric_tags, **tags}
        alert = self.correlator.correlate(source=source, vectors=vectors, tags=merged_tags)

        alerts: list[AnomalyAlert] = []
        if alert is not None:
            signature = self._alert_signature(alert)
            adjusted_confidence = self.feedback.adjust_confidence(signature, alert.confidence_score)
            alert.confidence_score = adjusted_confidence
            if adjusted_confidence < 0.45:
                alert.suppressed = True
                alert.suppression_reason = "feedback-false-positive-history"
            else:
                alerts.append(alert)

        vector_summary = {
            vector.name: {"score": round(vector.score, 4), "triggered": vector.triggered}
            for vector in vectors
        }
        return DetectionResponse(
            source=source,
            processed_logs=len(logs),
            processed_metrics=len(metrics),
            suppressed_events=suppressed_events,
            alerts=alerts,
            vector_summary=vector_summary,
        )

    def mark_false_positive(self, alert_id: str, signature: str | None = None) -> dict[str, Any]:
        normalized = (signature or alert_id).strip().lower()
        self.feedback.mark_false_positive(normalized)
        return {"status": "ok", "signature": normalized, "count": self.feedback.count(normalized)}

    @staticmethod
    def _alert_signature(alert: AnomalyAlert) -> str:
        principal = alert.tags.get("principal_id", "unknown")
        service = alert.tags.get("service", "unknown")
        vectors = ",".join(sorted(alert.vectors_triggered))
        return f"{principal}:{service}:{vectors}".lower()
