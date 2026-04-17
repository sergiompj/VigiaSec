from dataclasses import dataclass
from time import monotonic


@dataclass
class RateBudget:
    max_requests: int
    timeout_seconds: int
    consumed_requests: int = 0
    started_at: float = 0

    def __post_init__(self) -> None:
        self.started_at = monotonic()

    def consume(self, amount: int = 1) -> None:
        if self.consumed_requests + amount > self.max_requests:
            raise RuntimeError("Budget de requisicoes excedido")
        if monotonic() - self.started_at > self.timeout_seconds:
            raise RuntimeError("Timeout global do scan excedido")
        self.consumed_requests += amount
