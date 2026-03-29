from __future__ import annotations

from collections import deque
from typing import Any

import numpy as np

from app.engine.schemas import ResourceMetricPoint, VectorResult

try:
    import torch
    import torch.nn as nn

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False


if TORCH_AVAILABLE:

    class _ResourceVAE(nn.Module):
        def __init__(self, input_dim: int = 5, latent_dim: int = 2) -> None:
            super().__init__()
            self.encoder = nn.Sequential(
                nn.Linear(input_dim, 16),
                nn.ReLU(),
                nn.Linear(16, 8),
                nn.ReLU(),
            )
            self.mu = nn.Linear(8, latent_dim)
            self.logvar = nn.Linear(8, latent_dim)
            self.decoder = nn.Sequential(
                nn.Linear(latent_dim, 8),
                nn.ReLU(),
                nn.Linear(8, 16),
                nn.ReLU(),
                nn.Linear(16, input_dim),
            )

        def encode(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
            hidden = self.encoder(x)
            return self.mu(hidden), self.logvar(hidden)

        def reparameterize(self, mu: torch.Tensor, logvar: torch.Tensor) -> torch.Tensor:
            std = torch.exp(0.5 * logvar)
            eps = torch.randn_like(std)
            return mu + eps * std

        def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
            mu, logvar = self.encode(x)
            z = self.reparameterize(mu, logvar)
            recon = self.decoder(z)
            return recon, mu, logvar


class ResourceVAEDetector:
    """
    Path B: Resource anomaly detector.

    Models normal CPU/RAM/IO/egress behavior and flags spikes that are
    not explained by request volume.
    """

    def __init__(self) -> None:
        self._buffer: deque[list[float]] = deque(maxlen=8000)
        self._model = _ResourceVAE() if TORCH_AVAILABLE else None
        self._optimizer = torch.optim.Adam(self._model.parameters(), lr=1e-3) if TORCH_AVAILABLE else None
        self._trained = False
        self._fit_interval = 300
        self._updates = 0
        self._min_train_samples = 320

    def evaluate(self, metric: ResourceMetricPoint, window_features: dict[str, Any]) -> VectorResult:
        vector = self._metric_vector(metric)
        self._buffer.append(vector)
        self._updates += 1

        if self._updates % self._fit_interval == 0:
            self._fit_if_ready()

        zscore_spike = self._spike_without_load(vector, window_features)
        recon_score = self._vae_reconstruction_score(vector)
        score = max(zscore_spike, recon_score)
        triggered = score >= 0.65

        reason = "Resource behavior aligns with workload demand."
        if triggered:
            reason = "Resource spike not correlated with request load baseline."

        return VectorResult(
            name="resource",
            score=float(np.clip(score, 0.0, 1.0)),
            triggered=triggered,
            reason=reason,
            evidence={
                "instance_id": metric.instance_id,
                "service": metric.service,
                "cpu_pct": metric.cpu_pct,
                "memory_pct": metric.memory_pct,
                "io_wait_pct": metric.io_wait_pct,
                "request_rate": metric.request_rate,
                "network_egress_mb": metric.network_egress_mb,
                "spike_without_load_score": zscore_spike,
                "reconstruction_score": recon_score,
            },
        )

    @staticmethod
    def _metric_vector(metric: ResourceMetricPoint) -> list[float]:
        return [
            metric.cpu_pct / 100.0,
            metric.memory_pct / 100.0,
            metric.io_wait_pct / 100.0,
            min(metric.request_rate / 3000.0, 1.0),
            min(metric.network_egress_mb / 1000.0, 1.0),
        ]

    def _fit_if_ready(self) -> None:
        if not TORCH_AVAILABLE or self._model is None or self._optimizer is None:
            return
        if len(self._buffer) < self._min_train_samples:
            return

        dataset = torch.tensor(np.asarray(self._buffer, dtype=np.float32))
        self._model.train()
        for _ in range(6):
            recon, mu, logvar = self._model(dataset)
            recon_loss = torch.mean((recon - dataset) ** 2)
            kl_loss = -0.5 * torch.mean(1 + logvar - mu.pow(2) - logvar.exp())
            loss = recon_loss + (0.01 * kl_loss)
            self._optimizer.zero_grad(set_to_none=True)
            loss.backward()
            self._optimizer.step()
        self._trained = True

    def _vae_reconstruction_score(self, vector: list[float]) -> float:
        if not TORCH_AVAILABLE or self._model is None or not self._trained:
            return 0.0
        self._model.eval()
        with torch.no_grad():
            x = torch.tensor([vector], dtype=torch.float32)
            recon, _, _ = self._model(x)
            mse = float(torch.mean((recon - x) ** 2).item())
        return float(np.clip(mse * 8.0, 0.0, 1.0))

    @staticmethod
    def _spike_without_load(vector: list[float], window_features: dict[str, Any]) -> float:
        mean = np.asarray(window_features.get("rolling_mean", [0.0] * 5), dtype=np.float32)
        std = np.asarray(window_features.get("rolling_std", [1.0] * 5), dtype=np.float32)
        current = np.asarray(vector, dtype=np.float32)
        z = np.abs((current - mean) / std)

        # Vector layout: cpu, mem, io, request, egress
        resource_spike = float(max(z[0], z[1], z[2], z[4]))
        request_spike = float(z[3])
        if resource_spike < 2.5:
            return 0.0

        # High resource spike with low request rate deviation.
        mismatch = max(resource_spike - max(request_spike, 0.5), 0.0)
        return float(np.clip(mismatch / 5.0, 0.0, 1.0))
