"""Explicitly authorized, fixed-input service check using the Stage 2 adapter."""

import asyncio
from collections.abc import Callable
from urllib.parse import urlsplit

from ragguard.evaluation.adapters import HTTPAdapter, endpoint
from ragguard.evaluation.budget import Exhausted, Ledger
from ragguard.evaluation.contracts import AdapterSpec, Request
from ragguard.evidence import evidence
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status

from .models import ActivePolicy, Category, Record, record


def scope(policy: ActivePolicy) -> str:
    if not policy.enabled or not policy.endpoint or policy.endpoint not in policy.allowlist:
        raise ConfigurationError(
            "Active checking requires an enabled policy and an exact allowlisted endpoint."
        )
    url = endpoint(policy.endpoint)
    if any(char.isspace() or ord(char) < 32 or char in "*\\%" for char in url) or ".." in urlsplit(
        url
    ).path.split("/"):
        raise ConfigurationError(
            "Use a literal endpoint without wildcards, escapes or dot segments."
        )
    return url


async def service_check(
    policy: ActivePolicy, *, authorized: bool, announce: Callable[[str], None]
) -> list[Record]:
    if not authorized:
        raise ConfigurationError("Explicit runtime authorization required.")
    url = scope(policy)
    b = policy.budget
    announce(
        f"Authorized endpoint {url} | fixed service check | scheduled {policy.requests}, max requests {b.max_requests}, concurrency {b.concurrency}, rate {b.requests_per_second}/s, timeout {b.timeout_s}s, total {b.time_budget_s}s"
    )
    adapter = HTTPAdapter(
        AdapterSpec(kind="http", target=url, api_key_env=policy.api_key_env), b.timeout_s
    )
    ledger = Ledger(b)
    slots = iter(range(policy.requests))
    results = []

    async def worker() -> None:
        for i in slots:
            request = Request(case_id=f"service-check-{i + 1}", query="What is the service status?")

            async def call(req: Request = request) -> bool:
                res = await adapter.execute(req, 1)
                return res.error is None and res.answer is not None

            try:
                ok = await ledger.run(call, live=True, retries=0, timeout=b.timeout_s)
                status = Status.passed if ok else Status.error
            except Exhausted:
                status = Status.skipped
            except ConfigurationError:
                raise
            except Exception:
                status = Status.error
            results.append(
                record(
                    "ACTIVE.service",
                    Category.resilience,
                    "application-api",
                    status,
                    "Fixed service query outcome: " + status.value,
                    "Endpoint availability may affect users.",
                    "Verify service status through normal operational checks.",
                    evidence("active", "Request " + str(i + 1)),
                    anchor=str(i),
                    classification="confirmed",
                )
            )

    try:
        async with asyncio.TaskGroup() as group:
            for _ in range(min(b.concurrency, policy.requests)):
                group.create_task(worker())
    except* ConfigurationError:
        raise ConfigurationError("Service adapter configuration failed.") from None
    return sorted(results, key=lambda r: r.id)
