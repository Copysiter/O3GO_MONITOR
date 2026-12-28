from __future__ import annotations

import asyncio
import json
import re
import shlex

import asyncssh

from .config import Config
from .remote import BOOTSTRAP, remote_input


class RemoteError(RuntimeError):
    pass


def command_error(result):
    stderr = (result.stderr or "").lower()
    if "sudo: not found" in stderr or "sudo: command not found" in stderr:
        return "SSH подключён, но sudo не найден; для пользователя root задайте ssh.use_sudo: false"
    if "sudo:" in stderr and any(
        word in stderr for word in ("password", "not allowed", "not in the sudoers", "terminal is required")
    ):
        return "SSH подключён, но sudo не разрешён без запроса пароля; проверьте ssh.use_sudo и права пользователя"
    if result.exit_status == 127 or "no such file" in stderr or "not found" in stderr:
        return "SSH подключён, но Python не найден; проверьте ssh.python_path (нужен Python 3.9+)"
    if result.exit_status == 126 or "permission denied" in stderr:
        return "SSH подключён, но нет прав на запуск Python"
    return f"SSH подключён, но команда Python завершилась с кодом {result.exit_status}"


def parse_response(result):
    if len(result.stdout) > 4 * 1024 * 1024:
        raise RemoteError("Слишком большой ответ SSH")
    if not result.stdout.strip():
        raise RemoteError(
            command_error(result) if result.exit_status else "SSH подключён, но ответ команды пуст"
        )
    try:
        response = json.loads(result.stdout)
    except ValueError:
        raise RemoteError(
            command_error(result)
            if result.exit_status
            else "SSH подключён, но ответ команды не является JSON; проверьте посторонний вывод оболочки"
        ) from None
    if not isinstance(response, dict):
        raise RemoteError("SSH подключён, но формат ответа команды неверен")
    if response.get("ok") is not True:
        kind = response.get("error_type", "UnknownError")
        if not isinstance(kind, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", kind):
            kind = "UnknownError"
        hint = {
            "UnsupportedPython": "Нужен Python 3.9+",
            "ModuleNotFoundError": "Проверьте Python 3.9+ и его стандартную библиотеку",
            "PermissionError": "Недостаточно прав на чтение данных или выполнение команды",
        }.get(kind, "Проверьте настройки проекта и доступ к Docker/логам")
        raise RemoteError(f"SSH подключён, команда не выполнена ({kind}). {hint}")
    if result.exit_status:
        raise RemoteError(command_error(result))
    if not isinstance(response.get("result"), dict):
        raise RemoteError("SSH подключён, но данные в ответе команды неверны")
    return response["result"]


class SSHClient:
    def __init__(self, config: Config):
        self.config = config
        self.connections = {}
        self.locks = {name: asyncio.Lock() for name in config.hosts}
        self.channels = {name: asyncio.Semaphore(3) for name in config.hosts}

    async def connection(self, host_id):
        async with self.locks[host_id]:
            current = self.connections.get(host_id)
            if current is None or current.is_closed():
                cfg = self.config.hosts[host_id].ssh
                try:
                    current = await asyncssh.connect(
                        cfg.host,
                        port=cfg.port,
                        username=cfg.user,
                        password=cfg.password.get_secret_value(),
                        known_hosts=cfg.known_hosts_file,
                        client_keys=None,
                        agent_path=None,
                        config=None,
                        preferred_auth=["password"],
                        public_key_auth=False,
                        kbdint_auth=False,
                        password_auth=True,
                        connect_timeout=cfg.connect_timeout_seconds,
                        login_timeout=cfg.connect_timeout_seconds,
                        keepalive_interval=20,
                        keepalive_count_max=2,
                    )
                except (OSError, asyncssh.Error, ValueError) as exc:
                    raise RemoteError(f"SSH не подключён ({type(exc).__name__})") from None
                self.connections[host_id] = current
            return current

    async def call(self, host_id, operation, *, timeout=None, **payload):
        cfg = self.config.hosts[host_id].ssh
        command = shlex.join(
            (["sudo", "-n"] if cfg.use_sudo else []) + [cfg.python_path, "-I", "-B", "-c", BOOTSTRAP]
        )
        request = remote_input(self.config, host_id, operation, **payload)
        try:
            async with self.channels[host_id]:
                async with asyncio.timeout(timeout or cfg.command_timeout_seconds):
                    connection = await self.connection(host_id)
                    result = await connection.run(command, input=request, check=False)
                    return parse_response(result)
        except RemoteError:
            raise
        except (OSError, asyncssh.Error, TimeoutError, ValueError, KeyError) as exc:
            raise RemoteError(f"SSH-операция не завершена ({type(exc).__name__})") from None

    async def close(self):
        for connection in self.connections.values():
            connection.close()
        await asyncio.gather(
            *(connection.wait_closed() for connection in self.connections.values()), return_exceptions=True
        )
