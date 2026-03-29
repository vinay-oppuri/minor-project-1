from __future__ import annotations

from collections import defaultdict, deque

import numpy as np

from app.engine.schemas import CloudLogEvent, VectorResult

try:
    import torch
    import torch.nn as nn

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False


if TORCH_AVAILABLE:

    class _CallChainTransformer(nn.Module):
        def __init__(self, vocab_size: int, d_model: int = 48, nhead: int = 4, layers: int = 2) -> None:
            super().__init__()
            self.embedding = nn.Embedding(vocab_size, d_model)
            encoder_layer = nn.TransformerEncoderLayer(
                d_model=d_model,
                nhead=nhead,
                dim_feedforward=d_model * 2,
                batch_first=True,
            )
            self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=layers)
            self.head = nn.Linear(d_model, vocab_size)

        def forward(self, tokens: torch.Tensor) -> torch.Tensor:
            encoded = self.encoder(self.embedding(tokens))
            return self.head(encoded)


class SequenceTransformerDetector:
    """
    Path C: Sequence/logic anomaly detector.

    Detects broken microservice call chains such as destructive actions
    without prior authentication/authorization context.
    """

    def __init__(self) -> None:
        self._vocab: dict[str, int] = {"<pad>": 0}
        self._sequences: deque[list[int]] = deque(maxlen=5000)
        self._chains: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=24))

        self._model: _CallChainTransformer | None = None
        self._optimizer: torch.optim.Optimizer | None = None
        self._trained = False
        self._updates = 0
        self._fit_interval = 250

    def observe(self, event: CloudLogEvent) -> None:
        chain_key = f"{event.account_id}:{event.trace_id}"
        token = self._event_token(event)
        self._chains[chain_key].append(token)
        self._updates += 1

        self._token_id(token)
        sequence = [self._token_id(item) for item in self._chains[chain_key]]
        if len(sequence) >= 4:
            self._sequences.append(sequence)

        if self._updates % self._fit_interval == 0:
            self._fit_if_ready()

    def evaluate_latest(self, events: list[CloudLogEvent]) -> VectorResult:
        if not events:
            return VectorResult(
                name="sequence",
                score=0.0,
                triggered=False,
                reason="No sequence events available.",
                evidence={},
            )

        last = events[-1]
        chain_key = f"{last.account_id}:{last.trace_id}"
        chain = list(self._chains.get(chain_key, []))

        rule_score, rule_reason = self._rule_score(chain)
        model_score = self._model_score(chain)
        score = max(rule_score, model_score)
        triggered = score >= 0.60

        reason = "Call chain order looks valid."
        if triggered:
            reason = rule_reason if rule_score >= model_score else "Sequence likelihood drifted from normal chain."

        return VectorResult(
            name="sequence",
            score=float(np.clip(score, 0.0, 1.0)),
            triggered=triggered,
            reason=reason,
            evidence={
                "chain_key": chain_key,
                "chain_length": len(chain),
                "recent_chain": chain[-8:],
                "rule_score": rule_score,
                "model_score": model_score,
            },
        )

    @staticmethod
    def _event_token(event: CloudLogEvent) -> str:
        return f"{event.service}:{event.action}".lower()

    def _token_id(self, token: str) -> int:
        if token not in self._vocab:
            self._vocab[token] = len(self._vocab)
            self._model = None
            self._optimizer = None
            self._trained = False
        return self._vocab[token]

    def _fit_if_ready(self) -> None:
        if not TORCH_AVAILABLE:
            return
        if len(self._sequences) < 120 or len(self._vocab) < 8:
            return

        max_len = min(max(len(seq) for seq in self._sequences), 16)
        x_rows: list[list[int]] = []
        y_rows: list[list[int]] = []
        for seq in self._sequences:
            clipped = seq[-max_len:]
            if len(clipped) < 3:
                continue
            x = clipped[:-1]
            y = clipped[1:]
            x = [0] * (max_len - 1 - len(x)) + x
            y = [0] * (max_len - 1 - len(y)) + y
            x_rows.append(x)
            y_rows.append(y)
        if len(x_rows) < 64:
            return

        x_tensor = torch.tensor(x_rows, dtype=torch.long)
        y_tensor = torch.tensor(y_rows, dtype=torch.long)

        if self._model is None:
            self._model = _CallChainTransformer(vocab_size=len(self._vocab))
            self._optimizer = torch.optim.Adam(self._model.parameters(), lr=1e-3)

        assert self._optimizer is not None
        self._model.train()
        for _ in range(3):
            logits = self._model(x_tensor)
            loss = nn.functional.cross_entropy(
                logits.view(-1, logits.size(-1)),
                y_tensor.view(-1),
                ignore_index=0,
            )
            self._optimizer.zero_grad(set_to_none=True)
            loss.backward()
            self._optimizer.step()
        self._trained = True

    def _model_score(self, chain: list[str]) -> float:
        if not TORCH_AVAILABLE or not self._trained or self._model is None:
            return 0.0
        if len(chain) < 3:
            return 0.0

        ids = [self._vocab.get(token, 0) for token in chain[-12:]]
        x = torch.tensor([ids[:-1]], dtype=torch.long)
        y = torch.tensor(ids[1:], dtype=torch.long)
        self._model.eval()
        with torch.no_grad():
            logits = self._model(x)[0]
            loss = nn.functional.cross_entropy(logits, y, ignore_index=0)
        return float(np.clip(float(loss.item()) / 4.5, 0.0, 1.0))

    @staticmethod
    def _rule_score(chain: list[str]) -> tuple[float, str]:
        if not chain:
            return 0.0, "No sequence data."

        lowered = [item.lower() for item in chain]
        destructive_markers = ("delete", "terminate", "drop", "detach", "revoke")
        auth_markers = ("auth", "login", "assumerole", "authorize", "token")

        destructive_positions = [
            idx for idx, token in enumerate(lowered) if any(marker in token for marker in destructive_markers)
        ]
        if not destructive_positions:
            return 0.0, "No destructive call in chain."

        for index in destructive_positions:
            prior_window = lowered[max(0, index - 6) : index]
            has_auth = any(any(marker in token for marker in auth_markers) for token in prior_window)
            if not has_auth:
                return 0.92, "Destructive action observed without prior auth/assume-role context."

        return 0.25, "Destructive calls have normal auth context."
