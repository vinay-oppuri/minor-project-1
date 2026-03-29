from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.engine.parsers import CloudLogParser
from app.engine.schemas import SuppressionConfig
from app.engine.suppressor import NoiseSuppressor


def test_cloudtrail_parser_maps_core_fields() -> None:
    parser = CloudLogParser()
    event = parser.parse_log(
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
        }
    )

    assert event.provider == "aws"
    assert event.service == "iam.amazonaws.com"
    assert event.event_name == "UpdateAssumeRolePolicy"
    assert event.source_ip == "185.156.177.42"
    assert event.access_key_id == "AKIA_TEST"


def test_suppressor_skips_cicd_and_maintenance_noise() -> None:
    now = datetime.now(timezone.utc)
    config = SuppressionConfig(
        ci_cd_service_accounts={"arn:aws:iam::123:role/cicd-deployer"},
        maintenance_windows=[
            {
                "start_utc": now - timedelta(minutes=10),
                "end_utc": now + timedelta(minutes=10),
                "reason": "deploy-window",
            }
        ],
    )
    suppressor = NoiseSuppressor(config=config)
    parser = CloudLogParser()

    event = parser.parse_log(
        {
            "timestamp": now.isoformat(),
            "service": "eks-controller",
            "event": "ApplyDeployment",
            "sourceIPAddress": "10.0.0.12",
            "userIdentity": {"arn": "arn:aws:iam::123:role/cicd-deployer"},
        }
    )
    suppressed, reason = suppressor.should_suppress(event)
    assert suppressed is True
    assert reason in {"ci-cd-service-account", "maintenance-window:deploy-window"}
