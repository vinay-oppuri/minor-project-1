from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from app.engine.schemas import CloudLogEvent, ResourceMetricPoint

try:
    from drain3 import TemplateMiner
    from drain3.template_miner_config import TemplateMinerConfig
except ImportError:  # pragma: no cover - optional dependency
    TemplateMiner = None
    TemplateMinerConfig = None


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class CloudLogParser:
    """Parser for CloudTrail, K8s audit, and VPC flow style logs."""

    def __init__(self) -> None:
        if TemplateMiner is not None and TemplateMinerConfig is not None:
            config = TemplateMinerConfig()
            config.profiling_enabled = False
            self.template_miner: TemplateMiner | None = TemplateMiner(config=config)
        else:
            self.template_miner = None

    def parse_log(self, payload: dict[str, Any] | str) -> CloudLogEvent:
        if isinstance(payload, str):
            payload = {"message": payload}

        provider = _detect_provider(payload)
        timestamp = _parse_timestamp(payload)
        service, event_name, action = _detect_service_and_action(payload)
        principal_id = _principal(payload)
        access_key_id = _access_key(payload)
        source_ip = _source_ip(payload)
        user_agent = _user_agent(payload)
        region = _region(payload)
        account_id = _account_id(payload)
        message = _message(payload, service=service, event_name=event_name, source_ip=source_ip)
        template = self._template(message)

        metadata = dict(payload)
        metadata["template"] = template
        metadata["log_type"] = _log_type(payload)
        metadata["provider"] = provider

        status = payload.get("status") or payload.get("statusCode")
        try:
            status_code = int(status) if status is not None else None
        except (TypeError, ValueError):
            status_code = None

        return CloudLogEvent(
            timestamp=timestamp,
            provider=provider,
            account_id=account_id,
            region=region,
            service=service,
            event_name=event_name,
            action=action,
            principal_id=principal_id,
            access_key_id=access_key_id,
            source_ip=source_ip,
            user_agent=user_agent,
            status_code=status_code,
            trace_id=str(payload.get("trace_id") or payload.get("requestID") or payload.get("requestId") or "unknown"),
            message=message,
            metadata=metadata,
        )

    def parse_metric(self, payload: dict[str, Any]) -> ResourceMetricPoint:
        timestamp = _parse_timestamp(payload)
        provider = _detect_provider(payload)
        return ResourceMetricPoint(
            timestamp=timestamp,
            provider=provider,
            account_id=_account_id(payload),
            region=_region(payload),
            service=str(payload.get("service") or payload.get("resourceType") or "unknown"),
            instance_id=str(payload.get("instance_id") or payload.get("instanceId") or payload.get("pod") or "unknown"),
            cpu_pct=_safe_float(payload.get("cpu_pct") or payload.get("cpu") or payload.get("cpu_utilization")),
            memory_pct=_safe_float(
                payload.get("memory_pct") or payload.get("memory") or payload.get("memory_utilization")
            ),
            io_wait_pct=_safe_float(payload.get("io_wait_pct") or payload.get("io_wait") or payload.get("io")),
            request_rate=_safe_float(payload.get("request_rate") or payload.get("rps") or 0.0),
            network_egress_mb=_safe_float(
                payload.get("network_egress_mb") or payload.get("egress_mb") or payload.get("egress")
            ),
            metadata=dict(payload),
        )

    def _template(self, message: str) -> str:
        if not message:
            return "empty"
        if self.template_miner is not None:
            try:
                mined = self.template_miner.add_log_message(message)
                return str(mined.get("template_mined", message)).strip()
            except Exception:
                pass
        lowered = message.lower()
        lowered = re.sub(r"\b\d+\b", "<*>", lowered)
        lowered = _IP_RE.sub("<ip>", lowered)
        return lowered


def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _parse_timestamp(payload: dict[str, Any]) -> datetime:
    raw = (
        payload.get("timestamp")
        or payload.get("eventTime")
        or payload.get("time")
        or payload.get("ts")
        or datetime.now(timezone.utc).isoformat()
    )
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc)
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _detect_provider(payload: dict[str, Any]) -> str:
    source = str(payload.get("eventSource") or payload.get("resourceProvider") or payload.get("provider") or "").lower()
    if "amazonaws.com" in source or payload.get("awsRegion"):
        return "aws"
    if "microsoft" in source or "azure" in source:
        return "azure"
    if "googleapis.com" in source or "gcp" in source:
        return "gcp"
    return "unknown"


def _principal(payload: dict[str, Any]) -> str:
    identity = payload.get("userIdentity")
    if isinstance(identity, dict):
        return str(identity.get("arn") or identity.get("userName") or identity.get("principalId") or "unknown")
    user = payload.get("user")
    if isinstance(user, dict):
        return str(user.get("username") or user.get("uid") or "unknown")
    return str(payload.get("principal_id") or payload.get("principalId") or "unknown")


def _access_key(payload: dict[str, Any]) -> str:
    identity = payload.get("userIdentity")
    if isinstance(identity, dict):
        return str(identity.get("accessKeyId") or "unknown")
    return str(payload.get("accessKeyId") or payload.get("access_key_id") or "unknown")


def _source_ip(payload: dict[str, Any]) -> str:
    candidate = payload.get("sourceIPAddress") or payload.get("source_ip") or payload.get("ip")
    if candidate:
        return str(candidate)
    message = str(payload.get("message") or "")
    match = _IP_RE.search(message)
    if match:
        return match.group(0)
    return "unknown"


def _user_agent(payload: dict[str, Any]) -> str:
    return str(payload.get("userAgent") or payload.get("user_agent") or "unknown")


def _region(payload: dict[str, Any]) -> str:
    return str(payload.get("region") or payload.get("awsRegion") or payload.get("location") or "unknown")


def _account_id(payload: dict[str, Any]) -> str:
    identity = payload.get("userIdentity")
    if isinstance(identity, dict):
        return str(identity.get("accountId") or "unknown")
    return str(payload.get("accountId") or payload.get("subscriptionId") or "unknown")


def _log_type(payload: dict[str, Any]) -> str:
    if payload.get("eventSource") or payload.get("eventName"):
        return "cloudtrail"
    if payload.get("verb") and payload.get("objectRef"):
        return "k8s-audit"
    if payload.get("srcAddr") and payload.get("dstAddr"):
        return "vpc-flow"
    return "generic-cloud-log"


def _detect_service_and_action(payload: dict[str, Any]) -> tuple[str, str, str]:
    event_name = str(payload.get("eventName") or payload.get("event") or payload.get("verb") or "unknown")
    service = str(
        payload.get("service")
        or payload.get("eventSource")
        or payload.get("resourceType")
        or payload.get("objectRef", {}).get("resource")
        or "unknown"
    )
    action = str(payload.get("action") or event_name).lower()
    return service, event_name, action


def _message(payload: dict[str, Any], service: str, event_name: str, source_ip: str) -> str:
    if payload.get("message"):
        return str(payload.get("message"))
    parts = [f"service={service}", f"event={event_name}"]
    if source_ip != "unknown":
        parts.append(f"source_ip={source_ip}")
    error = payload.get("errorCode") or payload.get("errorMessage")
    if error:
        parts.append(f"error={error}")
    safe = {
        "status": payload.get("status"),
        "statusCode": payload.get("statusCode"),
        "readOnly": payload.get("readOnly"),
    }
    parts.append(json.dumps(safe, separators=(",", ":")))
    return " ".join(part for part in parts if part)
