import asyncio

import httpx
import pytest

from o3go_monitor.http_checks import check_endpoint


@pytest.mark.parametrize(
    "status,payload",
    [
        (200, {"service": "wrong", "status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}),
        (200, {"service": "o3go", "status": "ok", "checks": {"postgres": "ok"}}),
        (503, {"service": "o3go", "status": "error", "checks": {"postgres": "error", "redis": "ok"}}),
        (302, {}),
        (200, "<html>Login</html>"),
    ],
)
async def test_bad_health_contract(config, status, payload):
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(status, json=payload))
    ) as client:
        result = await check_endpoint(
            client, config.services["o3go"], config.services["o3go"].checks[0], config.monitor.http
        )
    assert not result["ok"]
    assert len(result["attempts"]) == 2
    assert all(attempt["latency_ms"] >= 0 for attempt in result["attempts"])


async def test_transient_and_recovery_confirmation(config):
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(503)
        return httpx.Response(
            200, json={"service": "o3go", "status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await check_endpoint(
            client,
            config.services["o3go"],
            config.services["o3go"].checks[0],
            config.monitor.http,
            recovering=True,
        )
    assert result["ok"] and result["transient"]
    assert len(calls) == 3


async def test_total_deadline_and_size_bound(config):
    async def slow(request):
        await asyncio.sleep(1)
        return httpx.Response(200)

    config.monitor.http.total_timeout_seconds = 0.01
    async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as client:
        result = await check_endpoint(
            client, config.services["o3go"], config.services["o3go"].checks[0], config.monitor.http
        )
    assert result["error"] == "timeout"
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 70000))
    ) as client:
        result = await check_endpoint(
            client, config.services["o3go"], config.services["o3go"].checks[0], config.monitor.http
        )
    assert result["error"] == "response_too_large"
