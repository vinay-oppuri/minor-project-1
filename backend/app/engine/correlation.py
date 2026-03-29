from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha1

from app.engine.schemas import AnomalyAlert, VectorResult


class VotingCorrelator:
    """
    Correlates vector outputs and escalates only when at least two vectors trigger.
    """

    THRESHOLDS = {
        "identity": 0.63,
        "resource": 0.65,
        "sequence": 0.60,
    }

    def correlate(
        self,
        source: str,
        vectors: list[VectorResult],
        tags: dict[str, str],
    ) -> AnomalyAlert | None:
        triggered = [
            vector
            for vector in vectors
            if vector.triggered or vector.score >= self.THRESHOLDS.get(vector.name, 0.65)
        ]

        if len(triggered) < 2:
            return None

        confidence = min(0.99, sum(vector.score for vector in triggered) / len(triggered))
        severity = self._severity(triggered=triggered, confidence=confidence)
        hint = self._mitigation_hint(triggered)
        vector_names = [vector.name for vector in triggered]

        digest_basis = f"{source}:{','.join(vector_names)}:{sorted(tags.items())}"
        alert_id = f"alrt-{sha1(digest_basis.encode('utf-8')).hexdigest()[:12]}"

        return AnomalyAlert(
            alert_id=alert_id,
            timestamp=datetime.now(timezone.utc),
            source=source,
            severity=severity,
            mitigation_hint=hint,
            confidence_score=confidence,
            vectors_triggered=vector_names,
            vectors=vectors,
            tags=tags,
        )

    @staticmethod
    def _severity(triggered: list[VectorResult], confidence: float) -> str:
        names = {vector.name for vector in triggered}
        if {"identity", "sequence"}.issubset(names) and confidence >= 0.8:
            return "Critical"
        if confidence >= 0.78:
            return "High"
        if confidence >= 0.65:
            return "Medium"
        return "Low"

    @staticmethod
    def _mitigation_hint(triggered: list[VectorResult]) -> str:
        names = {vector.name for vector in triggered}
        if "identity" in names and "sequence" in names:
            return "Rotate access key, require MFA re-auth, and block suspicious principal sessions."
        if "identity" in names and "resource" in names:
            return "Isolate workload, rotate credentials, and investigate egress or compute abuse."
        if "resource" in names and "sequence" in names:
            return "Throttle service, inspect deployment changes, and review service call-chain integrity."
        return "Escalate to incident response and validate account, workload, and network controls."
