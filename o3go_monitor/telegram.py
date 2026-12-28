from __future__ import annotations

import errno
import socket
import ssl
from asyncio import sleep

from aiogram.client.session.middlewares.base import BaseRequestMiddleware
from aiogram.exceptions import TelegramNetworkError, TelegramRetryAfter, TelegramServerError
from aiogram.methods import GetMe, GetUpdates
from aiohttp import ClientSSLError


def connection_error_reason(error):
    """Describe the cause without exposing request URLs, tokens or proxy credentials."""
    if isinstance(error, TelegramRetryAfter):
        return "Telegram ограничил частоту запросов"
    if isinstance(error, TelegramServerError):
        return "временная ошибка на стороне Telegram"
    cause, seen = error, set()
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause, TimeoutError):
            return "истекло время ожидания ответа"
        if isinstance(cause, socket.gaierror):
            return "не удалось определить IP-адрес (DNS)"
        if isinstance(cause, (ssl.SSLError, ClientSSLError)):
            return "ошибка защищённого соединения (TLS/сертификат)"
        if isinstance(cause, ConnectionRefusedError):
            return "соединение отклонено"
        if isinstance(cause, OSError) and cause.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
            return "нет сетевого маршрута до сервера"
        cause = (
            getattr(cause, "original", None)
            or cause.__cause__
            or cause.__context__
            or getattr(cause, "os_error", None)
        )
    return "сбой сетевого соединения"


class TelegramConnectionRetry(BaseRequestMiddleware):
    """Keep startup and long polling alive; message delivery uses the SQLite outbox."""

    def __init__(self, *, use_proxy=False):
        self.route = "через настроенный прокси" if use_proxy else "напрямую (без прокси)"

    async def __call__(self, make_request, bot, method):
        if not isinstance(method, (GetMe, GetUpdates)):
            # Retrying sends here could duplicate a message whose response was lost.
            return await make_request(bot, method)

        delay, failed = 5, False
        while True:
            try:
                result = await make_request(bot, method)
            except (TelegramNetworkError, TelegramServerError, TelegramRetryAfter) as exc:
                failed = True
                wait = max(1, exc.retry_after) if isinstance(exc, TelegramRetryAfter) else delay
                print(
                    f"Telegram: {connection_error_reason(exc)} ({type(exc).__name__}, "
                    f"{method.__api_method__}). Подключение {self.route}. "
                    f"Повтор через {wait} с. Проверки сервисов продолжаются.",
                    flush=True,
                )
                # Cancellation is intentionally not caught: SIGTERM stops polling even during backoff.
                await sleep(wait)
                delay = min(delay * 2, 60)
            else:
                if isinstance(method, GetMe):
                    print(f"Соединение с Telegram установлено: {self.route}.", flush=True)
                elif failed:
                    print("Соединение с Telegram восстановлено. Получение команд продолжается.", flush=True)
                return result
