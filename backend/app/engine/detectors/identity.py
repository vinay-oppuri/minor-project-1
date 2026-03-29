from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from math import radians, sin, cos, sqrt, atan2
from typing import Any

import numpy as np

from app.engine.schemas import CloudLogEvent, VectorResult

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover - optional dependency
    IsolationForest = None


@dataclass(slots=True)
class _IdentityState:
    last_seen: datetime | None = None
    last_region: str = "unknown"
    last_ip: str = "unknown"
    last_lat: float | None = None
    last_lon: float | None = None


class IdentityIsolationForestDetector:
    """
    Path A: IAM anomaly detector.

    Detects impossible travel and credential hopping with an isolation-forest
    profile (or heuristic fallback when sklearn is unavailable).
    """

    def __init__(self) -> None:
        self._state: dict[str, _IdentityState] = defaultdict(_IdentityState)
        self._known_ips: dict[str, set[str]] = defaultdict(set)
        self._known_agents: dict[str, set[str]] = defaultdict(set)
        self._known_access_keys: dict[str, set[str]] = defaultdict(set)
        self._train_buffer: deque[list[float]] = deque(maxlen=4096)
        self._model: IsolationForest | None = None
        self._retrain_every = 256
        self._processed = 0

    def evaluate(self, event: CloudLogEvent) -> VectorResult:
        principal = event.principal_id or "unknown"
        state = self._state[principal]

        ip_novelty = 1.0 if event.source_ip not in self._known_ips[principal] else 0.0
        ua_novelty = 1.0 if event.user_agent not in self._known_agents[principal] else 0.0
        key_novelty = 1.0 if event.access_key_id not in self._known_access_keys[principal] else 0.0

        region_switch = 1.0 if state.last_region != "unknown" and event.region != state.last_region else 0.0
        time_gap_mins = _time_gap_minutes(state.last_seen, event.timestamp)
        fast_switch = 1.0 if region_switch and time_gap_mins < 45 else 0.0

        travel_score = _impossible_travel_score(state=state, event=event, gap_minutes=time_gap_mins)
        feature = [
            ip_novelty,
            ua_novelty,
            key_novelty,
            region_switch,
            fast_switch,
            min(time_gap_mins / 60.0, 1.0),
            travel_score,
        ]

        self._train_buffer.append(feature)
        self._processed += 1
        if self._processed % self._retrain_every == 0:
            self._fit_model_if_ready()

        forest_score = self._score_with_isolation_forest(feature)
        heuristic_score = min(
            0.99,
            (0.28 * ip_novelty)
            + (0.20 * ua_novelty)
            + (0.24 * key_novelty)
            + (0.18 * fast_switch)
            + (0.24 * travel_score),
        )
        score = max(forest_score, heuristic_score)
        triggered = score >= 0.63
        reason = "Identity behavior within baseline."
        if triggered:
            reason = "Potential credential hopping or impossible travel behavior."

        # Update baselines after scoring.
        self._known_ips[principal].add(event.source_ip)
        self._known_agents[principal].add(event.user_agent)
        self._known_access_keys[principal].add(event.access_key_id)
        state.last_seen = event.timestamp
        state.last_region = event.region
        state.last_ip = event.source_ip

        lat = _get_float(event.metadata, ("geo_lat", "latitude"))
        lon = _get_float(event.metadata, ("geo_lon", "longitude"))
        if lat is not None and lon is not None:
            state.last_lat = lat
            state.last_lon = lon

        return VectorResult(
            name="identity",
            score=float(np.clip(score, 0.0, 1.0)),
            triggered=triggered,
            reason=reason,
            evidence={
                "principal_id": principal,
                "ip_novelty": ip_novelty,
                "user_agent_novelty": ua_novelty,
                "access_key_novelty": key_novelty,
                "fast_region_switch": fast_switch,
                "travel_score": travel_score,
                "time_gap_mins": round(time_gap_mins, 2),
            },
        )

    def _fit_model_if_ready(self) -> None:
        if IsolationForest is None:
            return
        if len(self._train_buffer) < 256:
            return
        arr = np.asarray(self._train_buffer, dtype=np.float32)
        model = IsolationForest(
            n_estimators=80,
            contamination=0.08,
            random_state=42,
            n_jobs=1,
        )
        model.fit(arr)
        self._model = model

    def _score_with_isolation_forest(self, feature: list[float]) -> float:
        if self._model is None:
            return 0.0
        arr = np.asarray([feature], dtype=np.float32)
        decision = float(self._model.decision_function(arr)[0])
        # Lower decision value -> more anomalous.
        normalized = float(np.clip((0.5 - decision), 0.0, 1.0))
        return normalized


def _time_gap_minutes(last_seen: datetime | None, current: datetime) -> float:
    if last_seen is None:
        return 9999.0
    delta = current - last_seen
    return max(delta.total_seconds() / 60.0, 0.0)


def _get_float(metadata: dict[str, Any], keys: tuple[str, ...]) -> float | None:
    for key in keys:
        value = metadata.get(key)
        if value is None:
            continue
        try:
            return float(value)
        except (TypeError, ValueError):
            continue
    return None


def _impossible_travel_score(state: _IdentityState, event: CloudLogEvent, gap_minutes: float) -> float:
    lat = _get_float(event.metadata, ("geo_lat", "latitude"))
    lon = _get_float(event.metadata, ("geo_lon", "longitude"))
    if lat is None or lon is None or state.last_lat is None or state.last_lon is None:
        return 0.0
    if gap_minutes <= 0:
        return 1.0
    distance_km = _haversine(state.last_lat, state.last_lon, lat, lon)
    speed_kmh = distance_km / (gap_minutes / 60.0)
    if speed_kmh <= 700:
        return 0.0
    if speed_kmh >= 1200:
        return 1.0
    return (speed_kmh - 700) / 500


def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    d_lat = radians(lat2 - lat1)
    d_lon = radians(lon2 - lon1)
    a = sin(d_lat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(d_lon / 2) ** 2
    c = 2 * atan2(sqrt(a), sqrt(1 - a))
    return radius_km * c
