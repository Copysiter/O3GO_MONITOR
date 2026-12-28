import asyncio
import errno
import socket
import ssl
from unittest.mock import AsyncMock, call

import pytest
from aiogram.exceptions import (
    TelegramNetworkError,
    TelegramRetryAfter,
    TelegramServerError,
    TelegramUnauthorizedError,
)
from aiogram.methods import GetMe, GetUpdates, SendMessage
from aiogram.types import BotFullInfo

from o3go_monitor.bot import TelegramApp
from o3go_monitor.engine import Engine
from o3go_monitor.telegram import TelegramConnectionRetry, connection_error_reason


def bot_info():
    return BotFullInfo(
        id=123456789,
        is_bot=True,
        first_name="Test",
        username="test_bot",
        can_join_groups=False,
        can_read_all_group_messages=False,
        supports_guest_queries=False,
        supports_inline_queries=False,
        needs_inline_query_location=False,
        can_connect_to_business=False,
        has_main_web_app=False,
        has_topics_enabled=False,
        allows_users_to_create_topics=False,
        has_topic_sidebar=False,
        can_manage_bots=False,
        supports_join_request_queries=False,
    )


@pytest.mark.parametrize("restore_connection", [False, True])
async def test_startup_network_error_does_not_stop_monitoring(
    config, db, remote, http, monkeypatch, restore_connection
):
    engine = Engine(config, db, remote, http)
    app = TelegramApp(engine)
    request_failed = asyncio.Event()
    polling_started = asyncio.Event()
    allow_retry = asyncio.Event()
    retry_finished = asyncio.Event()
    attempts = 0

    async def retry_wait(delay):
        assert delay == 5
        try:
            await allow_retry.wait()
        finally:
            retry_finished.set()

    monkeypatch.setattr("o3go_monitor.telegram.sleep", retry_wait)

    async def request(bot, method, timeout=None):
        nonlocal attempts
        if isinstance(method, GetMe):
            attempts += 1
            if attempts == 1:
                request_failed.set()
                error = TelegramNetworkError(method=method, message="Request timeout error")
                error.original = TimeoutError()
                raise error
            return bot_info()
        assert isinstance(method, GetUpdates)
        polling_started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(app.bot.session, "make_request", request)
    original_polling = app.dispatcher.start_polling

    async def polling(*args, **kwargs):
        # Exercise the real dispatcher without changing pytest's process signal handlers.
        kwargs["handle_signals"] = False
        await original_polling(*args, **kwargs)

    monkeypatch.setattr(app.dispatcher, "start_polling", polling)
    runner = asyncio.create_task(app.run())
    try:
        await asyncio.wait_for(request_failed.wait(), 2)
        # A complete scheduled cycle must finish while getMe is still unavailable.
        async with asyncio.timeout(2):
            while await db.state("last_cycle") is None and not runner.done():
                await asyncio.sleep(0.01)
        assert not runner.done(), "Telegram startup failure terminated monitoring"
        assert await db.state("last_cycle") is not None
        if restore_connection:
            allow_retry.set()
            await asyncio.wait_for(polling_started.wait(), 2)
            assert attempts == 2
        else:
            assert attempts == 1
            assert not retry_finished.is_set()
        await app.dispatcher.stop_polling()
        await asyncio.wait_for(runner, 2)
        assert retry_finished.is_set()
    finally:
        if not runner.done():
            await app.dispatcher.stop_polling()
        await asyncio.gather(runner, return_exceptions=True)


@pytest.mark.parametrize("method", [GetMe(), GetUpdates(timeout=10)])
async def test_connection_retry_is_bounded_and_recovers_without_exposing_secrets(method, monkeypatch, capsys):
    error = TelegramNetworkError(method=method, message="private-token-and-proxy-password")
    error.original = TimeoutError("private-token-and-proxy-password")
    result = object()
    request = AsyncMock(side_effect=[error] * 6 + [result])
    sleep = AsyncMock()
    monkeypatch.setattr("o3go_monitor.telegram.sleep", sleep)
    assert await TelegramConnectionRetry(use_proxy=True)(request, None, method) is result
    assert sleep.await_args_list == [call(delay) for delay in (5, 10, 20, 40, 60, 60)]
    assert request.await_count == 7
    output = capsys.readouterr().out
    assert "истекло время ожидания" in output
    assert "через настроенный прокси" in output
    assert "установлено" in output or "восстановлено" in output
    assert "private-token-and-proxy-password" not in output


async def test_temporary_server_failure_and_retry_after_are_respected(monkeypatch):
    method = GetMe()
    request = AsyncMock(
        side_effect=[
            TelegramServerError(method=method, message="Internal Server Error"),
            TelegramRetryAfter(method=method, message="Too Many Requests", retry_after=90),
            True,
        ]
    )
    sleep = AsyncMock()
    monkeypatch.setattr("o3go_monitor.telegram.sleep", sleep)
    assert await TelegramConnectionRetry()(request, None, method) is True
    assert sleep.await_args_list == [call(5), call(90)]


@pytest.mark.parametrize(
    ("method", "error_type"),
    [(GetMe(), TelegramUnauthorizedError), (SendMessage(chat_id=42, text="test"), TelegramNetworkError)],
)
async def test_invalid_token_and_message_sends_are_not_retried(method, error_type, monkeypatch):
    error = error_type(method=method, message="request failed")
    request = AsyncMock(side_effect=error)
    sleep = AsyncMock()
    monkeypatch.setattr("o3go_monitor.telegram.sleep", sleep)
    with pytest.raises(error_type):
        await TelegramConnectionRetry()(request, None, method)
    assert request.await_count == 1
    sleep.assert_not_awaited()


@pytest.mark.parametrize(
    ("cause", "expected"),
    [
        (TimeoutError("secret"), "истекло время ожидания"),
        (socket.gaierror(socket.EAI_NONAME, "secret"), "DNS"),
        (ssl.SSLError("secret"), "TLS/сертификат"),
        (ConnectionRefusedError("secret"), "соединение отклонено"),
        (OSError(errno.ENETUNREACH, "secret"), "нет сетевого маршрута"),
        (OSError("secret"), "сбой сетевого соединения"),
    ],
)
def test_safe_connection_error_reasons(cause, expected):
    error = TelegramNetworkError(method=GetMe(), message="secret")
    error.original = cause
    assert expected in connection_error_reason(error)
    assert "secret" not in connection_error_reason(error)
    del error.original
    error.__context__ = cause
    assert expected in connection_error_reason(error)


def test_unhandled_network_error_exits_with_failure(config, monkeypatch, capsys):
    from o3go_monitor import cli

    error = TelegramNetworkError(method=GetMe(), message="private-token-and-proxy-password")
    monkeypatch.setattr("sys.argv", ["o3go_monitor", "run"])
    monkeypatch.setattr(cli, "load_config", lambda *args, **kwargs: config)
    monkeypatch.setattr(cli, "validate_live", lambda config: None)
    monkeypatch.setattr(cli, "execute", AsyncMock(side_effect=error))
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 1
    output = capsys.readouterr().err
    assert "TelegramNetworkError" in output
    assert "private-token-and-proxy-password" not in output
