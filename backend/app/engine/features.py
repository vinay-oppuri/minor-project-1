from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime
from typing import Any

import numpy as np

from app.engine.schemas import CloudLogEvent, ResourceMetricPoint


class FeatureExtractor:
    """
    Builds low-latency features from logs and metrics.

    Includes rolling windows, seasonal hourly baseline, and metadata tags.
    """

    def __init__(self, window_size: int = 60) -> None:
        self.window_size = max(window_size, 10)
        self._resource_windows: dict[str, deque[list[float]]] = defaultdict(
            lambda: deque(maxlen=self.window_size)
        )
        self._hourly_baseline: dict[str, dict[int, list[list[float]]]] = defaultdict(
            lambda: defaultdict(list)
        )

    def metric_vector(self, metric: ResourceMetricPoint) -> list[float]:
        return [
            float(metric.cpu_pct),
            float(metric.memory_pct),
            float(metric.io_wait_pct),
            float(metric.request_rate),
            float(metric.network_egress_mb),
        ]

    def update_metric_windows(self, metric: ResourceMetricPoint) -> dict[str, Any]:
        key = f"{metric.account_id}:{metric.region}:{metric.service}:{metric.instance_id}"
        vector = self.metric_vector(metric)
        window = self._resource_windows[key]
        window.append(vector)
        self._hourly_baseline[key][metric.timestamp.hour].append(vector)
        return self.resource_window_features(key, metric.timestamp)

    def resource_window_features(self, key: str, timestamp: datetime) -> dict[str, Any]:
        window = list(self._resource_windows[key])
        if not window:
            return {
                "rolling_mean": [0.0] * 5,
                "rolling_std": [1.0] * 5,
                "seasonal_mean": [0.0] * 5,
                "window_size": 0,
            }

        arr = np.asarray(window, dtype=np.float32)
        rolling_mean = arr.mean(axis=0).tolist()
        rolling_std = (arr.std(axis=0) + 1e-6).tolist()

        seasonal_samples = self._hourly_baseline[key].get(timestamp.hour, [])
        if seasonal_samples:
            seasonal = np.asarray(seasonal_samples, dtype=np.float32)
            seasonal_mean = seasonal.mean(axis=0).tolist()
        else:
            seasonal_mean = rolling_mean

        return {
            "rolling_mean": rolling_mean,
            "rolling_std": rolling_std,
            "seasonal_mean": seasonal_mean,
            "window_size": len(window),
        }

    @staticmethod
    def metadata_tags_for_log(event: CloudLogEvent) -> dict[str, str]:
        return {
            "provider": event.provider,
            "account_id": event.account_id,
            "region": event.region,
            "service": event.service,
            "principal_id": event.principal_id,
            "trace_id": event.trace_id,
        }

    @staticmethod
    def metadata_tags_for_metric(metric: ResourceMetricPoint) -> dict[str, str]:
        return {
            "provider": metric.provider,
            "account_id": metric.account_id,
            "region": metric.region,
            "service": metric.service,
            "instance_id": metric.instance_id,
        }
