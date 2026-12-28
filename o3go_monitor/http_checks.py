from __future__ import annotations

import asyncio
import json
import time

import httpx

from .config import Check, HTTPSettings, Service


def valid_health(data, check: Check) -> bool:
    return (
        isinstance(data, dict)
        and data.get("service") == check.expected_service
        and data.get("status") == "ok"
        and isinstance(data.get("checks"), dict)
        and all(data["checks"].get(key) == value for key, value in check.expected_checks.items())
    )


async def one_attempt(client: httpx.AsyncClient, url: str, check: Check, settings: HTTPSettings):
    started = time.monotonic()
    result = {"ok": False, "status_code": None, "error": None, "checks": {}}
    try:
        async with asyncio.timeout(settings.total_timeout_seconds):
            async with client.stream(
                "GET",
                url,
                headers={"Cache-Control": "no-cache"},
                timeout=httpx.Timeout(
                    settings.total_timeout_seconds, connect=settings.connect_timeout_seconds
                ),
                follow_redirects=False,
            ) as response:
                result["status_code"] = response.status_code
                body = bytearray()
                async for part in response.aiter_bytes():
                    body.extend(part)
                    if len(body) > settings.max_response_bytes:
                        raise ValueError("response_too_large")
                try:
                    data = json.loads(body)
                except (ValueError, UnicodeError):
                    data = None
                if isinstance(data, dict) and isinstance(data.get("checks"), dict):
                    # Preserve only expected dependency statuses, not arbitrary server payloads.
                    result["checks"] = {
                        key: "ok" if data["checks"].get(key) == "ok" else "error"
                        for key in check.expected_checks
                    }
                result["ok"] = response.status_code == 200 and valid_health(data, check)
                if not result["ok"]:
                    result["error"] = (
                        "unexpected_response"
                        if response.status_code == 200
                        else f"http_{response.status_code}"
                    )
    except (TimeoutError, httpx.TimeoutException):
        result["error"] = "timeout"
    except httpx.ConnectError:
        result["error"] = "connection_dns_or_tls"
    except httpx.HTTPError:
        result["error"] = "http_transport"
    except ValueError:
        result["error"] = "response_too_large"
    finally:
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
        result["ts"] = time.time()
    return result


async def check_endpoint(client, service: Service, check: Check, settings: HTTPSettings, recovering=False):
    if not check.enabled:
        return {"id": check.id, "enabled": False, "required": check.required, "attempts": []}
    attempts, consecutive = [], 0
    successes_needed = settings.recovery_successes if recovering else 1
    # Failure confirmation and recovery confirmation are distinct, bounded counters.
    failures = 0
    for index in range(settings.attempts + successes_needed - 1):
        if index:
            await asyncio.sleep(settings.retry_delay_seconds)
        result = await one_attempt(client, check.resolved_url(service.base_url), check, settings)
        attempts.append(result)
        consecutive = consecutive + 1 if result["ok"] else 0
        failures = failures + 1 if not result["ok"] else 0
        if consecutive >= successes_needed or failures >= settings.attempts:
            break
    return {
        "id": check.id,
        "enabled": True,
        "required": check.required,
        "ok": consecutive >= successes_needed,
        "last_ok": attempts[-1]["ok"],
        "recovering": attempts[-1]["ok"] and consecutive < successes_needed,
        "latency_ms": attempts[-1]["latency_ms"],
        "status_code": attempts[-1]["status_code"],
        "error": attempts[-1]["error"],
        "checks": attempts[-1]["checks"],
        "attempts": attempts,
        "transient": any(not item["ok"] for item in attempts) and consecutive >= successes_needed,
    }


async def check_service(client, service, settings, recovering=False):
    results = await asyncio.gather(
        *(check_endpoint(client, service, check, settings, recovering) for check in service.checks)
    )
    return {item["id"]: item for item in results}
