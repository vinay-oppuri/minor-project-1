from __future__ import annotations

from datetime import datetime, timezone

from app.engine.schemas import CloudLogEvent, MaintenanceWindow, SuppressionConfig


class NoiseSuppressor:
    """Suppress known expected-noise events to reduce alert fatigue."""

    def __init__(self, config: SuppressionConfig | None = None) -> None:
        self.config = config or SuppressionConfig()
        self._ci_cd_accounts = {item.lower() for item in self.config.ci_cd_service_accounts}

    def should_suppress(self, event: CloudLogEvent) -> tuple[bool, str | None]:
        principal = event.principal_id.lower()
        if principal in self._ci_cd_accounts:
            return True, "ci-cd-service-account"

        text = f"{event.event_name} {event.message} {event.user_agent}".lower()
        if any(keyword in text for keyword in self.config.healthcheck_keywords):
            return True, "healthcheck-noise"

        now = event.timestamp.astimezone(timezone.utc)
        for window in self.config.maintenance_windows:
            if window.is_active(now):
                return True, f"maintenance-window:{window.reason}"

        return False, None

    def add_maintenance_window(self, start_utc: datetime, end_utc: datetime, reason: str) -> None:
        self.config.maintenance_windows.append(
            MaintenanceWindow(start_utc=start_utc, end_utc=end_utc, reason=reason)
        )
