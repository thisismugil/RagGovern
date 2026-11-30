"""A single ledger shared by adapter calls, judges, embeddings and retries."""

import asyncio
from collections.abc import Awaitable, Callable
from time import monotonic
from typing import TypeVar

from ragguard.exceptions import ConfigurationError

from .adapters import NoObservation
from .contracts import Budget

T = TypeVar("T")


class Exhausted(Exception):
    pass


class Ledger:
    def __init__(self, budget: Budget) -> None:
        self.budget = budget
        self.started = monotonic()
        self.deadline = self.started + budget.time_budget_s
        self.next_slot = self.started
        self.requests = 0
        self.reserved = 0.0
        self.lock = asyncio.Lock()

    async def run(
        self, call: Callable[[], Awaitable[T]], *, live: bool, retries: int, timeout: float
    ) -> T:
        b = self.budget
        for attempt in range(retries + 1):
            async with self.lock:
                delay = max(0.0, self.next_slot - monotonic()) if live else 0.0
                cost = (b.per_request_ceiling_usd or 0.0) if live else 0.0
                if (
                    self.requests >= b.max_requests
                    or monotonic() + delay >= self.deadline
                    or b.max_cost_usd is not None
                    and self.reserved + cost > b.max_cost_usd + 1e-12
                ):
                    raise Exhausted
                self.requests += 1
                self.reserved += cost
                if live:
                    self.next_slot = monotonic() + delay + 1 / b.requests_per_second
            if delay:
                await asyncio.sleep(delay)
            remaining = self.deadline - monotonic()
            if remaining <= 0:
                raise Exhausted
            try:
                return await asyncio.wait_for(call(), min(timeout, remaining))
            except (NoObservation, ConfigurationError, TimeoutError):
                raise
            except Exception:
                if attempt == retries:
                    raise
        raise RuntimeError("Unreachable retry state")
