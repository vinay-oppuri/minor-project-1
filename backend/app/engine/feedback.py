from __future__ import annotations

from collections import Counter


class FalsePositiveFeedbackStore:
    """In-memory feedback store to down-rank repeated false positives."""

    def __init__(self) -> None:
        self._signature_counts: Counter[str] = Counter()

    def mark_false_positive(self, signature: str) -> None:
        key = signature.strip().lower()
        if key:
            self._signature_counts[key] += 1

    def adjust_confidence(self, signature: str, confidence: float) -> float:
        key = signature.strip().lower()
        if not key:
            return confidence
        count = self._signature_counts.get(key, 0)
        reduction = min(0.35, 0.05 * count)
        return max(0.0, confidence - reduction)

    def count(self, signature: str) -> int:
        return self._signature_counts.get(signature.strip().lower(), 0)
