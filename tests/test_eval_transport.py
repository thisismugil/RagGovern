import asyncio
import json

import pytest

from ragguard.evaluation.adapters import post_json


def test_http_transport_no_redirect_and_timeout(monkeypatch):
    httpx = pytest.importorskip("httpx")
    observed = []

    async def resolve(host, port):
        assert host == "example.com" and port == 443
        return "93.184.216.34"

    monkeypatch.setattr("ragguard.evaluation.adapters.destination", resolve)

    def handle(req):
        assert (
            req.headers["Host"] == "example.com" and req.extensions["sni_hostname"] == "example.com"
        )
        assert req.url.host == "93.184.216.34"
        observed.append((str(req.url), json.loads(req.content)))
        if req.url.path == "/timeout":
            raise httpx.ReadTimeout("private-data")
        if req.url.path == "/redirect":
            return httpx.Response(307, headers={"location": "https://other.example/private"})
        return httpx.Response(200, json={"answer": "found"})

    original = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw)
    )

    def run(path):
        return asyncio.run(post_json("https://example.com/" + path, {"query": "q"}, {}, 1))

    assert run("query") == {"answer": "found"}
    with pytest.raises(httpx.HTTPStatusError):
        run("redirect")
    with pytest.raises(TimeoutError):
        run("timeout")
    assert len(observed) == 3 and all("other.example" not in url for url, _ in observed)
