import asyncio
import json

from aiogram.client.telegram import TelegramAPIServer
from pydantic import SecretStr

from o3go_monitor.bot import TelegramApp
from o3go_monitor.engine import Engine
from o3go_monitor.http_checks import check_endpoint
from o3go_monitor.security import redact


async def test_only_telegram_uses_proxy_even_with_global_proxy_environment(config, db, remote, monkeypatch):
    proxy_requests, direct_requests, errors = [], [], []

    async def request_headers(reader):
        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        length = next(
            (
                int(line.split(b":", 1)[1])
                for line in header.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            ),
            0,
        )
        if length:
            await asyncio.wait_for(reader.readexactly(length), 5)
        return header.decode()

    async def respond(writer, payload):
        body = json.dumps(payload).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()

    async def proxy_handler(reader, writer):
        try:
            connect = await request_headers(reader)
            assert connect.startswith("CONNECT ")
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            proxy_requests.append(await request_headers(reader))
            await respond(
                writer,
                {
                    "ok": True,
                    "result": {
                        "id": 123456789,
                        "is_bot": True,
                        "first_name": "Test",
                        "username": "test_bot",
                        "can_join_groups": False,
                        "can_read_all_group_messages": False,
                        "supports_guest_queries": False,
                        "supports_inline_queries": False,
                        "needs_inline_query_location": False,
                        "can_connect_to_business": False,
                        "has_main_web_app": False,
                        "has_topics_enabled": False,
                        "allows_users_to_create_topics": False,
                        "has_topic_sidebar": False,
                        "can_manage_bots": False,
                        "supports_join_request_queries": False,
                    },
                },
            )
        except Exception as exc:
            errors.append(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    async def health_handler(reader, writer):
        try:
            direct_requests.append(await request_headers(reader))
            await respond(
                writer, {"service": "o3go", "status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}
            )
        except Exception as exc:
            errors.append(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    proxy_server = await asyncio.start_server(proxy_handler, "127.0.0.1", 0)
    health_server = await asyncio.start_server(health_handler, "127.0.0.1", 0)
    proxy_url = f"http://127.0.0.1:{proxy_server.sockets[0].getsockname()[1]}"
    health_url = f"http://127.0.0.1:{health_server.sockets[0].getsockname()[1]}"
    config.telegram.proxy_url = SecretStr(proxy_url)
    config.services["o3go"].base_url = health_url
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, proxy_url)
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    engine = Engine(config, db, remote=remote)
    app = TelegramApp(engine)
    # Both servers are local test doubles; no real Telegram or monitored hosts are contacted.
    app.bot.session.api = TelegramAPIServer.from_base(health_url)
    try:
        me = await asyncio.wait_for(app.bot.get_me(), 5)
        assert me.id == 123456789
        assert len(proxy_requests) == 1 and "getMe" in proxy_requests[0]
        assert not direct_requests
        result = await check_endpoint(
            engine.http, config.services["o3go"], config.services["o3go"].checks[0], config.monitor.http
        )
        assert result["ok"]
        assert len(direct_requests) == 1 and "GET /health/ready " in direct_requests[0]
        assert len(proxy_requests) == 1
        assert not errors
    finally:
        await app.bot.session.close()
        await engine.close()
        proxy_server.close()
        health_server.close()
        await proxy_server.wait_closed()
        await health_server.wait_closed()


def test_socks_proxy_credentials_are_redacted():
    assert redact("socks5://proxy-user:proxy-password@proxy.test:1080") == (
        "socks5://[REDACTED]@proxy.test:1080"
    )
