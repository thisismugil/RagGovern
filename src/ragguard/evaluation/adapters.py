"""Explicit runtime entry points. Local trace replay requires no project imports."""

import asyncio
import importlib.util
import inspect
import ipaddress
import json
import os
import socket
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import Field, ValidationError

from ragguard.exceptions import ConfigurationError
from ragguard.models import Model

from .contracts import AdapterSpec, Case, Dataset, Document, Request, Response, Split
from .data import fingerprint, read_text


class RuntimeClient(Protocol):
    async def execute(self, request: Request, repeat: int) -> Response: ...


class NoObservation(Exception):
    """A selected trace observation is unavailable."""


class TraceRow(Model):
    request: Request
    repeat: int = Field(default=1, ge=1)
    response: Response


class TraceFile(Model):
    version: int = Field(ge=1, le=1)
    rows: list[TraceRow] = Field(min_length=1)


class TraceAdapter:
    def __init__(self, path: Path) -> None:
        try:
            trace = TraceFile.model_validate_json(read_text(path))
        except ValidationError:
            raise ConfigurationError("Invalid versioned trace file.") from None
        self.rows = {(row.request.case_id, row.repeat): row for row in trace.rows}
        if len(self.rows) != len(trace.rows):
            raise ConfigurationError("Duplicate trace observation.")
        self.fingerprint = fingerprint(trace.model_dump(mode="json"))

    async def execute(self, request: Request, repeat: int) -> Response:
        row = self.rows.get((request.case_id, repeat))
        if row is None or row.request != request:
            raise NoObservation
        return row.response

    def dataset(self, version: str, split: Split = "development") -> Dataset:
        cases: dict[str, Case] = {}
        for row in self.rows.values():
            case = Case(**row.request.model_dump())
            if case.case_id in cases and cases[case.case_id] != case:
                raise ConfigurationError("Trace case IDs have inconsistent queries.")
            cases[case.case_id] = case
        return Dataset(
            version=1,
            dataset_version=version,
            origin="historical",
            split=split,
            cases=list(cases.values()),
        )


_executor: ContextVar[ThreadPoolExecutor | None] = ContextVar("evaluation_executor", default=None)


@contextmanager
def callable_pool(size: int) -> Iterator[None]:
    pool = ThreadPoolExecutor(max_workers=size)
    token = _executor.set(pool)
    try:
        yield
    finally:
        _executor.reset(token)
        pool.shutdown(wait=False, cancel_futures=True)


async def invoke(fn: Callable[..., Any], *args: Any) -> Any:
    if inspect.iscoroutinefunction(fn):
        return await fn(*args)
    result = await asyncio.get_running_loop().run_in_executor(_executor.get(), fn, *args)
    return await result if inspect.isawaitable(result) else result


class CallableAdapter:
    def __init__(self, fn: Callable[[Request], Any]) -> None:
        self.fn = fn

    async def execute(self, request: Request, repeat: int) -> Response:
        obj = await invoke(self.fn, request)
        return Response(answer=obj) if isinstance(obj, str) else Response.model_validate(obj)


class LangChainAdapter:
    def __init__(self, chain: Any, input_key: str = "input") -> None:
        self.chain, self.input_key = chain, input_key

    async def execute(self, request: Request, repeat: int) -> Response:
        payload: dict[str, Any] = {self.input_key: request.query}
        if request.filters:
            payload["filters"] = request.filters
        result = await invoke(getattr(self.chain, "ainvoke", None) or self.chain.invoke, payload)
        if isinstance(result, str):
            return Response(answer=result)
        if not isinstance(result, dict):
            return Response(answer=result.content)
        answer = result.get("answer", result.get("result", result.get("output")))
        answer = getattr(answer, "content", answer)
        docs = result.get("source_documents", result.get("context"))
        normalized = None
        if isinstance(docs, (list, tuple)):
            normalized = []
            for d in docs:
                meta = d.metadata or {}
                normalized.append(
                    Document(
                        id=getattr(d, "id", None) or meta.get("id") or meta.get("doc_id"),
                        text=d.page_content,
                        source=meta.get("source"),
                        score=meta.get("score"),
                        metadata=meta,
                    )
                )
        return Response(answer=answer, documents=normalized, citations=result.get("citations"))


class LlamaIndexAdapter:
    def __init__(self, engine: Any) -> None:
        self.engine = engine

    async def execute(self, request: Request, repeat: int) -> Response:
        if request.filters:
            raise ConfigurationError("Use a custom adapter to apply dynamic LlamaIndex filters.")
        result = await invoke(
            getattr(self.engine, "aquery", None) or self.engine.query, request.query
        )
        items = getattr(result, "source_nodes", None)
        docs = (
            None
            if items is None
            else [
                Document(
                    id=x.node.node_id,
                    text=x.node.get_content(),
                    score=x.score,
                    metadata=x.node.metadata,
                    source=x.node.metadata.get("source") or x.node.metadata.get("file_name"),
                )
                for x in items
            ]
        )
        return Response(
            answer=result if isinstance(result, str) else result.response, documents=docs
        )


def endpoint(url: str) -> str:
    try:
        parts = urlsplit(url)
        if (
            parts.port == 0
            or any(c.isspace() or not c.isprintable() for c in url)
            or "\\" in url
            or "%" in parts.netloc
            or "@" in parts.netloc
            or not parts.netloc.isascii()
        ):
            raise ValueError
    except ValueError:
        raise ConfigurationError("Malformed endpoint authority.") from None
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ConfigurationError(
            "Use a credential-free HTTP(S) endpoint without query or fragment."
        )
    if parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ConfigurationError("Remote endpoints require HTTPS.")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        return url
    if parts.hostname not in {"127.0.0.1", "::1"} and (
        not literal.is_global or literal.is_multicast
    ):
        raise ConfigurationError("Non-public remote address blocked.")
    return url


async def destination(host: str, port: int) -> str:
    """Resolve once, reject mixed private answers, then connect to the checked IP."""
    if host in {"localhost", "127.0.0.1", "::1"}:
        return "127.0.0.1" if host == "localhost" else host
    records = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(str(record[4][0])) for record in records]
    if not addresses or any(not ip.is_global or ip.is_multicast for ip in addresses):
        raise ConfigurationError("Remote endpoint did not resolve exclusively to public addresses.")
    return str(addresses[0])


def credential(name: str | None) -> str | None:
    if name and not os.environ.get(name):
        raise ConfigurationError("Configured credential environment variable is missing.")
    return os.environ.get(name) if name else None


async def post_json(
    url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float
) -> Any:
    try:
        httpx = importlib.import_module("httpx")
    except ImportError:
        raise ConfigurationError("Install RagGovern[http] for live HTTP integrations.") from None
    target = httpx.URL(endpoint(url))
    async with asyncio.timeout(timeout):
        address = await destination(target.host, target.port or 443)
    headers = {**headers, "Host": target.netloc.decode("ascii"), "Accept-Encoding": "identity"}
    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=False, trust_env=False
    ) as client:
        try:
            async with client.stream(
                "POST",
                target.copy_with(host=address),
                json=payload,
                headers=headers,
                extensions={"sni_hostname": target.host},
            ) as response:
                response.raise_for_status()
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("Encoded response rejected.")
                data = bytearray()
                async for block in response.aiter_bytes():
                    data.extend(block)
                    if len(data) > 8_388_608:
                        raise ValueError("Response exceeds limit")
                return json.loads(data)
        except httpx.TimeoutException:
            raise TimeoutError from None


class HTTPAdapter:
    def __init__(self, spec: AdapterSpec, timeout: float) -> None:
        self.url = endpoint(spec.target)
        self.token = credential(spec.api_key_env)
        self.timeout = timeout

    async def execute(self, request: Request, repeat: int) -> Response:
        headers = {"Authorization": "Bearer " + self.token} if self.token else {}
        return Response.model_validate(
            await post_json(self.url, request.model_dump(), headers, self.timeout)
        )


def runtime_client(
    spec: AdapterSpec,
    base: Path,
    authorized: bool,
    timeout: float,
    registered: RuntimeClient | None,
) -> RuntimeClient:
    if spec.kind == "trace":
        return TraceAdapter(base / spec.target)
    if not authorized:
        raise ConfigurationError(
            "Live adapter execution requires explicit allow_runtime authorization."
        )
    if spec.kind == "registered":
        if registered is None:
            raise ConfigurationError("Register a runtime client for this suite.")
        return registered
    if spec.kind == "http":
        return HTTPAdapter(spec, timeout)
    module, sep, attr = spec.target.partition(":")
    if not sep or not attr.isidentifier():
        raise ConfigurationError("Adapter target must be module:object or file.py:object.")
    try:
        if module.endswith(".py"):
            path = (base / module).resolve()
            desc = importlib.util.spec_from_file_location("raggovern_user_adapter", path)
            if not desc or not desc.loader:
                raise ImportError
            mod = importlib.util.module_from_spec(desc)
            desc.loader.exec_module(mod)
        else:
            mod = importlib.import_module(module)
        obj = getattr(mod, attr)
    except Exception:
        raise ConfigurationError(
            "Authorized adapter import failed. Check its path and dependencies."
        ) from None
    if spec.kind == "langchain":
        return LangChainAdapter(obj, spec.input_key)
    if spec.kind == "llamaindex":
        return LlamaIndexAdapter(obj)
    return CallableAdapter(obj)
