from __future__ import annotations

from app.engine.schemas import DetectionRequest
from app.engine.service import CloudAnomalyDetectionService


def test_detection_service_escalates_on_multi_vector_signal() -> None:
    service = CloudAnomalyDetectionService()

    logs = [
        {
            "timestamp": "2026-03-29T20:15:01Z",
            "service": "auth-service",
            "event": "UserLogin",
            "action": "Login",
            "sourceIPAddress": "10.0.0.5",
            "userAgent": "aws-cli/2.11",
            "principal_id": "user-a",
            "accessKeyId": "AKIA_BASELINE",
        },
        {
            "timestamp": "2026-03-29T20:16:01Z",
            "service": "rds.amazonaws.com",
            "event": "DeleteDBInstance",
            "action": "DeleteDBInstance",
            "sourceIPAddress": "185.156.177.42",
            "userAgent": "Boto3/1.26.151",
            "principal_id": "user-a",
            "accessKeyId": "AKIA_NEW_KEY",
        },
    ]
    metrics = [
        {
            "timestamp": "2026-03-29T20:16:01Z",
            "provider": "aws",
            "account_id": "123",
            "region": "us-east-1",
            "service": "rds",
            "instance_id": "db-primary",
            "cpu_pct": 96.0,
            "memory_pct": 93.0,
            "io_wait_pct": 88.0,
            "request_rate": 12.0,
            "network_egress_mb": 940.0,
        }
    ]

    response = service.detect(DetectionRequest(source="unit-test", logs=logs, metrics=metrics))
    assert response.alerts
    alert = response.alerts[0]
    assert len(alert.vectors_triggered) >= 2
    assert alert.confidence_score > 0.6
    assert alert.severity in {"Critical", "High", "Medium"}


def test_feedback_lowers_confidence_for_repeat_false_positive() -> None:
    service = CloudAnomalyDetectionService()
    signature = "user-a:rds:identity,sequence"
    for _ in range(4):
        service.mark_false_positive(alert_id="alrt-1", signature=signature)
    adjusted = service.feedback.adjust_confidence(signature, 0.8)
    assert adjusted < 0.8
