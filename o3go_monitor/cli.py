from __future__ import annotations

import argparse
import asyncio
import fcntl
import getpass
import json
import logging
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from argon2 import PasswordHasher, extract_parameters

from .config import ConfigError, load_config
from .db import Database
from .engine import Engine
from .reports import report_text


def validate_live(config):
    if not re.fullmatch(r"\d{6,}:[a-zA-Z0-9_-]{20,}", config.telegram.token.get_secret_value()):
        raise ConfigError("Заполните TELEGRAM_BOT_TOKEN в .env")
    try:
        extract_parameters(config.telegram.password_hash.get_secret_value())
    except Exception:
        raise ConfigError("Создайте BOT_LOGIN_PASSWORD_HASH командой hash-password") from None
    for name, host in config.hosts.items():
        if host.ssh.host in {"192.0.2.10", "192.0.2.20"} or host.ssh.host.endswith(".example.com"):
            raise ConfigError(f"Замените адрес hosts.{name}.ssh.host в config/services.yml")
        if host.ssh.password.get_secret_value() in {"CHANGE_ME", "", "not-required-for-offline-command"}:
            raise ConfigError(f"Заполните SSH-пароль сервера {name} в .env")
        path = Path(host.ssh.known_hosts_file)
        if not path.is_file() or not path.read_text().strip():
            raise ConfigError(f"Подготовьте known_hosts для сервера {name}; см. README.md")
    for name, service in config.services.items():
        for check in service.checks:
            if check.enabled and (urlsplit(check.resolved_url(service.base_url)).hostname or "").endswith(
                ".example.com"
            ):
                raise ConfigError(f"Замените URL проверки {name}/{check.id} в config/services.yml")


def instance_lock(path):
    lock_path = Path(path).with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise ConfigError(
            "Другой экземпляр уже работает с этой SQLite. Используйте /check в Telegram."
        ) from None
    return handle


async def execute(args, config):
    lock = instance_lock(config.storage.sqlite_path) if args.command in {"run", "check-once"} else None
    db = await Database(config.storage.sqlite_path).open()
    try:
        if args.command == "backup":
            await db.backup(args.output)
            print(f"Резервная копия сохранена: {args.output}")
            return
        if args.command == "actions":
            rows = await db.rows(
                "SELECT id,host,service,component,status,detail FROM recovery_actions ORDER BY created DESC LIMIT 20"
            )
            print(json.dumps(rows, ensure_ascii=False, indent=2))
            return
        engine = Engine(config, db)
        if args.command == "run":
            from .bot import TelegramApp

            app = TelegramApp(engine)
            try:
                print("O3GO Monitor запущен. Проверки сервисов активны; подключаюсь к Telegram.", flush=True)
                await app.run()
            finally:
                await engine.close()
        else:
            try:
                report = await engine.check("CLI, без действий")
                print(report_text(report, config.monitor.report_timezone, config.monitor.interval_seconds))
            finally:
                await engine.close()
    finally:
        await db.close()
        if lock:
            lock.close()


def health(config):
    path = Path(config.storage.sqlite_path).resolve()
    try:
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2) as connection:
            row = connection.execute("SELECT value FROM runtime_state WHERE key='last_cycle'").fetchone()
        if (
            not row
            or time.time() - json.loads(row[0])
            > config.monitor.interval_seconds + config.monitor.cycle_timeout_seconds + 60
        ):
            return 1
        return 0
    except (OSError, sqlite3.Error, ValueError):
        return 1


def main():
    parser = argparse.ArgumentParser(description="O3GO Monitor — Telegram monitoring")
    parser.add_argument("--config", default=os.environ.get("O3GO_MONITOR_CONFIG", "config/services.yml"))
    parser.add_argument("--env-file", default=".env")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "check-once", "health", "actions"):
        commands.add_parser(name)
    validate = commands.add_parser("validate")
    validate.add_argument(
        "--template", action="store_true", help="Проверить структуру без секретов и серверов"
    )
    password = commands.add_parser("hash-password")
    password.add_argument("--stdin", action="store_true", help="Читать пароль из stdin вместо терминала")
    backup = commands.add_parser("backup")
    backup.add_argument("--output", required=True)
    args = parser.parse_args()
    # Do not let library exception traces expose Telegram URLs or incoming login updates.
    logging.basicConfig(level=logging.CRITICAL)
    try:
        if args.command == "hash-password":
            value = (
                sys.stdin.readline().rstrip("\r\n")
                if args.stdin
                else getpass.getpass("Пароль входа в бота: ")
            )
            if len(value) < 4:
                raise ConfigError("Для входа в бота используйте пароль длиной от 4 символов")
            if not args.stdin and value != getpass.getpass("Повторите пароль: "):
                raise ConfigError("Пароли не совпадают")
            print("BOT_LOGIN_PASSWORD_HASH='" + PasswordHasher().hash(value) + "'")
            return
        require_secrets = args.command in {"run", "check-once"} or (
            args.command == "validate" and not args.template
        )
        config = load_config(args.config, env_file=args.env_file, require_secrets=require_secrets)
        if args.command == "health":
            raise SystemExit(health(config))
        if require_secrets:
            validate_live(config)
        if args.command == "validate":
            print(
                f"Настройки корректны: {len(config.hosts)} сервера, {len(config.services)} приложения. "
                + (
                    "Секреты и подключения не проверялись."
                    if args.template
                    else "Соединения с серверами не выполнялись."
                )
            )
            return
        asyncio.run(execute(args, config))
    except ConfigError as exc:
        print(f"Ошибка настройки: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        print(
            f"Операция не завершена ({type(exc).__name__}); проверьте настройки и доступность.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
