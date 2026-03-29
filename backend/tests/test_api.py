from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.server import app


def test_health_endpoint() -> None:
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert "vectors" in payload


def test_detect_endpoint_with_cloud_logs() -> None:
    client = TestClient(app)
    response = client.post(
        "/detect",
        json={
            "source": "api-test",
            "logs": [
                {
                    "eventTime": "2026-03-29T20:15:45Z",
                    "eventSource": "iam.amazonaws.com",
                    "eventName": "UpdateAssumeRolePolicy",
                    "sourceIPAddress": "185.156.177.42",
                    "userIdentity": {
                        "arn": "arn:aws:iam::123456789012:user/admin-ops",
                        "accessKeyId": "AKIA_TEST",
                        "accountId": "123456789012",
                    },
                    "awsRegion": "us-east-1",
                },
                {
                    "timestamp": "2026-03-29T20:16:01Z",
                    "service": "rds.amazonaws.com",
                    "event": "DeleteDBInstance",
                    "action": "DeleteDBInstance",
                    "sourceIPAddress": "185.156.177.42",
                    "principal_id": "arn:aws:iam::123456789012:user/admin-ops",
                },
            ],
            "metrics": [],
            "tags": {"env": "test"},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["processed_logs"] == 2
    assert "vector_summary" in payload
