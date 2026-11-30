import asyncio
from time import monotonic

import pytest

from ragguard.evaluation import Budget
from ragguard.evaluation.budget import Exhausted, Ledger


def test_retries_share_limits_and_cost_and_rate():
    async def exercise():
        clock = []
        ledger = Ledger(
            Budget(
                retries=2, max_cost_usd=0.02, per_request_ceiling_usd=0.01, requests_per_second=40
            )
        )

        async def transient():
            clock.append(monotonic())
            if len(clock) == 1:
                raise ValueError()
            return 3

        assert await ledger.run(transient, live=True, retries=2, timeout=1) == 3
        with pytest.raises(Exhausted):
            await ledger.run(transient, live=True, retries=2, timeout=1)
        assert ledger.requests == 2 and ledger.reserved == 0.02 and clock[1] - clock[0] >= 0.019

    asyncio.run(exercise())


def test_deadline_prevents_request_in_next_rate_slot():
    async def exercise():
        ledger = Ledger(Budget(time_budget_s=0.5, requests_per_second=1))

        async def call():
            return True

        assert await ledger.run(call, live=True, retries=0, timeout=1)
        with pytest.raises(Exhausted):
            await ledger.run(call, live=True, retries=0, timeout=1)
        assert ledger.requests == 1

    asyncio.run(exercise())
