from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from datetime import datetime
from zoneinfo import ZoneInfo

from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.filters import Command
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    Message,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
)
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

from .db import ActionDenied
from .reports import (
    chunk_html,
    chunks,
    incident_card_text,
    incident_list_text,
    log_check_html,
    report_html,
    stamp,
)
from .telegram import TelegramConnectionRetry


def inline_keyboard(rows):
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text=text, callback_data=data) for text, data in row] for row in rows
        ]
    )


def keyboard(rows):
    return ReplyKeyboardMarkup(
        keyboard=[[KeyboardButton(text=text) for text, _ in row] for row in rows],
        resize_keyboard=True,
        is_persistent=True,
        input_field_placeholder="Выберите действие",
    )


NOTIFICATION_LABELS = {
    True: "🔕 Откл. оповещение",
    False: "🔔 Вкл. оповещение",
}
MENU_ROWS = [
    [("💾 Последний отчет", "nav:status"), ("🚀 Проверить сейчас", "nav:check")],
    [("🗄️ Серверы", "nav:hosts"), ("⚙️ Сервисы", "nav:services")],
    [("⚠️ Проверка логов", "nav:logs"), (NOTIFICATION_LABELS[False], "nav:notifications")],
]
BACK_ROW = [("Меню", "nav:menu")]


def menu_keyboard(subscribed):
    rows = [list(row) for row in MENU_ROWS]
    rows[-1][-1] = (NOTIFICATION_LABELS[bool(subscribed)], "nav:notifications")
    return keyboard(rows)


class AccessMiddleware(BaseMiddleware):
    def __init__(self, engine):
        self.engine = engine

    async def __call__(self, handler, event, data):
        user = event.from_user
        message = event if isinstance(event, Message) else event.message
        if not user or not message or message.chat.type != "private":
            if isinstance(event, CallbackQuery):
                await event.answer("Доступ только в личном чате", show_alert=True)
            return None
        command = (
            (event.text or "").split(maxsplit=1)[0].split("@")[0]
            if isinstance(event, Message) and event.text
            else ""
        )
        public = command in {"/start", "/help", "/login"}
        authorized = await self.engine.db.user(user.id, self.engine.auth_version)
        if not public and not authorized:
            if isinstance(event, CallbackQuery):
                await event.answer("Войдите: /login <password>", show_alert=True)
            else:
                await event.answer(
                    "Для доступа отправьте /login <password>", reply_markup=ReplyKeyboardRemove()
                )
            return None
        data["authorized"] = authorized
        return await handler(event, data)


class TelegramApp:
    def __init__(self, engine):
        self.engine = engine
        self.config = engine.config
        proxy = self.config.telegram.proxy_url
        session = AiohttpSession(proxy=proxy.get_secret_value() if proxy else None)
        session.middleware.register(TelegramConnectionRetry(use_proxy=bool(proxy)))
        self.bot = Bot(
            self.config.telegram.token.get_secret_value(),
            session=session,
        )
        self.dispatcher = Dispatcher()
        self.router = Router()
        self.router.message.outer_middleware(AccessMiddleware(engine))
        self.router.callback_query.outer_middleware(AccessMiddleware(engine))
        self.login_lock = asyncio.Semaphore(2)
        self.send_locks = {}
        self.tasks = set()
        self.scope_labels = {
            **{f"service:{name}": cfg.title for name, cfg in self.config.services.items()},
            **{f"host:{name}": cfg.title for name, cfg in self.config.hosts.items()},
        }
        rows = [*MENU_ROWS, BACK_ROW]
        for name in self.config.services:
            rows.extend(self.service_rows(name, admin=True))
        self.menu_routes = {text: value for row in rows for text, value in row}
        for label in NOTIFICATION_LABELS.values():
            self.menu_routes[label] = "nav:notifications"
        self.register()
        self.dispatcher.include_router(self.router)

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)

        def finished(done):
            self.tasks.discard(done)
            if not done.cancelled():
                done.exception()

        task.add_done_callback(finished)

    def admin(self, user_id):
        return user_id in self.config.telegram.admin_user_ids

    def selection_message(self, action):
        if action == "hosts":
            items = self.config.hosts
            prompt = "🗄️ Выберите сервер"
        else:
            items = self.config.services
            prompt = "⚙️ Выберите сервис" if action == "services" else "⚠️ Выберите сервис для проверки логов"
        return prompt, inline_keyboard([[(cfg.title, f"nav:{action}:{name}") for name, cfg in items.items()]])

    def service_action_keyboard(self, name, admin=False):
        recovery = self.config.services[name].recovery
        row = [
            ("Проверить", f"nav:check:{name}"),
            ("Проверка логов", f"nav:logs:{name}"),
        ]
        if admin and recovery.manual_restart_services:
            row.append(("Перезапустить", f"nav:restart:{name}"))
        if admin and recovery.manual_start_services:
            row.append(("Запустить", f"nav:start:{name}"))
        return inline_keyboard([row])

    def resolve_service(self, target):
        if target in self.config.services:
            return target
        wanted = str(target).strip().casefold()
        for name, cfg in self.config.services.items():
            if cfg.title.casefold() == wanted:
                return name
        return None

    def resolve_host(self, target):
        if target in self.config.hosts:
            return target
        wanted = str(target).strip().casefold()
        for name, cfg in self.config.hosts.items():
            if cfg.title.casefold() == wanted:
                return name
        return None

    def resolve_target(self, target):
        return self.resolve_service(target) or self.resolve_host(target)

    def service_rows(self, name, admin=False):
        rows = [[(f"🔄 Проверить {name}", f"nav:check:{name}")], [(f"🧾 Ошибки {name}", f"nav:logs:{name}")]]
        if admin:
            recovery = self.config.services[name].recovery
            for action, label, components in (
                ("restart", "♻️ Перезапустить", recovery.manual_restart_services),
                ("start_container", "Запустить", recovery.manual_start_services),
            ):
                rows.extend(
                    [
                        [(f"{label} {name} / {component}", f"action:{action}:{name}:{component}")]
                        for component in components
                    ]
                )
        return [*rows, BACK_ROW]

    async def current_menu(self, user_id):
        user = await self.engine.db.user(user_id, self.engine.auth_version)
        return menu_keyboard(bool(user and user["subscribed"]))

    async def send_private(self, user_id, text, markup=None, *, parse_mode=None):
        messages = [text] if isinstance(text, str) else text
        if parse_mode == "HTML":
            parts = [part for message in messages for part in chunk_html(message)]
        else:
            parts = [part for message in messages for part in chunks(message)]
        async with self.send_locks.setdefault(user_id, asyncio.Lock()):
            for index, part in enumerate(parts):
                for attempt in range(3):
                    user = await self.engine.db.user(user_id, self.engine.auth_version)
                    if not user:
                        return
                    if markup is None:
                        markup = menu_keyboard(bool(user["subscribed"]))
                    try:
                        await self.bot.send_message(
                            user["chat_id"],
                            part,
                            reply_markup=markup if index == len(parts) - 1 else None,
                            parse_mode=parse_mode,
                        )
                        break
                    except TelegramRetryAfter as exc:
                        if attempt == 2:
                            raise
                        await asyncio.sleep(exc.retry_after)

    async def send_html(self, user_id, text, markup=None):
        await self.send_private(user_id, text, markup=markup, parse_mode="HTML")

    async def send_document(self, user_id, filename, data, caption=None, markup=None):
        async with self.send_locks.setdefault(user_id, asyncio.Lock()):
            for attempt in range(3):
                user = await self.engine.db.user(user_id, self.engine.auth_version)
                if not user:
                    return
                if markup is None:
                    markup = menu_keyboard(bool(user["subscribed"]))
                try:
                    await self.bot.send_document(
                        chat_id=user["chat_id"],
                        document=BufferedInputFile(data, filename=filename),
                        caption=caption,
                        reply_markup=markup,
                        request_timeout=120,
                    )
                    return
                except TelegramRetryAfter as exc:
                    if attempt == 2:
                        raise
                    await asyncio.sleep(exc.retry_after)

    async def send_report(
        self, user_id, report, target=None, *, markup=None, active_incidents=None, icon=None
    ):
        if icon is None:
            if target in self.config.hosts:
                icon = "🗄️"
            elif target in self.config.services:
                icon = "⚙️"
            else:
                icon = "💾"
        if not report:
            await self.send_private(user_id, f"{icon} Проверок ещё нет. Нажмите «Проверить сейчас».")
            return
        if active_incidents is None:
            active_incidents = await self.active_incident_count()
        html = report_html(
            report,
            self.config.monitor.report_timezone,
            self.config.monitor.interval_seconds,
            target,
            active_incidents=active_incidents,
        )
        stale = time.time() - report["finished"] > self.config.monitor.interval_seconds + 90
        if target is not None and target in report.get("hosts", {}):
            label = report["hosts"][target].get("title", target)
            safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", str(label)).strip("._") or "server"
            filename = f"{safe}_server_{report['id']}.html"
            caption = (
                f"{icon} {label} — сервер\n"
                f"Проверка #{report['id']}\n"
                f"{stamp(report['finished'], self.config.monitor.report_timezone)}"
            )
        elif target is not None and target in report.get("services", {}):
            label = report["services"][target].get("title", target)
            safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", str(label)).strip("._") or "service"
            filename = f"{safe}_service_{report['id']}.html"
            caption = (
                f"{icon} {label} — сервис\n"
                f"Проверка #{report['id']}\n"
                f"{stamp(report['finished'], self.config.monitor.report_timezone)}"
            )
        else:
            filename = f"o3go_monitor_report_{report['id']}.html"
            caption = (
                f"{icon} O3GO Monitor — проверка #{report['id']}\n"
                f"{stamp(report['finished'], self.config.monitor.report_timezone)}\n"
                f"Сервисов: {len(report['services'])} · серверов: {len(report['hosts'])}"
            )
        if stale:
            caption += "\nДанные устарели"
        await self.send_document(user_id, filename, html.encode("utf-8"), caption, markup=markup)

    async def route_menu(self, user_id, value):
        parts = value.split(":")
        if parts[0] == "nav":
            await self.navigate(user_id, parts[1], parts[2] if len(parts) > 2 else None)
        elif len(parts) == 2 and parts[0] == "incident" and parts[1].isdigit():
            await self.show_incident(user_id, int(parts[1]))
        elif len(parts) == 4 and parts[0] == "action":
            if not self.admin(user_id):
                await self.send_private(user_id, "Действие доступно только администратору")
                return
            await self.prepare_action(user_id, parts[1], parts[2], parts[3])

    async def discard_callback_message(self, query):
        message = query.message
        delete = getattr(message, "delete", None)
        if delete is None:
            return
        try:
            await delete()
        except (TelegramBadRequest, TelegramForbiddenError):
            pass

    async def active_incident_count(self):
        rows = await self.engine.db.rows("SELECT COUNT(*) AS n FROM incidents WHERE closed IS NULL")
        return int(rows[0]["n"]) if rows else 0

    async def show_incident(self, user_id, incident_id):
        rows = await self.engine.db.rows("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if not rows:
            await self.send_private(user_id, "Инцидент не найден")
            return
        await self.send_html(
            user_id,
            incident_card_text(rows[0], self.config.monitor.report_timezone, self.scope_labels),
        )

    def register(self):
        @self.router.message(Command("start"))
        async def start(message: Message, authorized=None):
            if authorized:
                await message.answer(
                    f"O3GO Monitor\nВыберите действие\nВаш Telegram ID: {message.from_user.id}",
                    reply_markup=await self.current_menu(message.from_user.id),
                )
            else:
                await message.answer(
                    "🤖 O3GO Monitor\nПроверяю сервисы и ресурсы серверов каждые 5 минут.\n\n"
                    "Для доступа отправьте:\n/login <password>\n\n"
                    f"Ваш Telegram ID: {message.from_user.id}",
                    reply_markup=ReplyKeyboardRemove(),
                )

        @self.router.message(Command("login"))
        async def login(message: Message):
            try:
                await message.delete()
            except (TelegramBadRequest, TelegramForbiddenError):
                pass
            parts = (message.text or "").split(maxsplit=1)
            if len(parts) != 2 or not parts[1] or len(parts[1]) > 1024:
                await message.answer("Используйте /login <password>")
                return
            cfg = self.config.telegram
            attempt = await self.engine.db.reserve_login(
                message.from_user.id,
                cfg.login_window_seconds,
                cfg.login_max_attempts,
                cfg.global_login_max_attempts,
            )
            if attempt is None:
                await message.answer(
                    f"Лимит попыток. Повторите вход через {cfg.login_window_seconds // 60} минут."
                )
                return
            try:
                async with self.login_lock:
                    accepted = await asyncio.to_thread(
                        PasswordHasher().verify, cfg.password_hash.get_secret_value(), parts[1]
                    )
            except (VerificationError, ValueError):
                accepted = False
            if not accepted:
                await message.answer("Пароль не принят")
                return
            expiry = time.time() + cfg.session_ttl_days * 86400
            await self.engine.db.login(
                attempt,
                message.from_user.id,
                message.chat.id,
                self.engine.auth_version,
                expiry,
                cfg.subscribe_after_login,
            )
            await message.answer(
                "✅ Вход выполнен\n"
                f"Сессия действует до {stamp(expiry, self.config.monitor.report_timezone)}\n"
                f"Уведомления {'включены' if cfg.subscribe_after_login else 'выключены'}",
                reply_markup=await self.current_menu(message.from_user.id),
            )

        @self.router.message(Command("logout"))
        async def logout(message: Message):
            await self.engine.db.logout(message.from_user.id)
            await message.answer(
                "Вы вышли. Доступ и уведомления отключены.", reply_markup=ReplyKeyboardRemove()
            )

        @self.router.message(Command("help"))
        async def help_command(message: Message, authorized=None):
            markup = await self.current_menu(message.from_user.id) if authorized else ReplyKeyboardRemove()
            await message.answer(
                "/start — меню и ваш Telegram ID\n/login <password> — вход\n/logout — выход\n"
                "/status — последний отчёт\n/check [сервис] — новая проверка\n"
                "/hosts — серверы\n/services — сервисы\n/logs <сервис> — ошибка сегодня\n"
                "/incidents — инциденты\n/notifications — подписка\n"
                "/restart <сервис> <контейнер> — подтверждение перезапуска\n"
                "/maintenance <сервис или host:имя> <30m|off> — обслуживание\n"
                "Управление контейнерами доступно администраторам.",
                reply_markup=markup,
            )

        @self.router.message(
            Command("status", "check", "hosts", "services", "logs", "incidents", "notifications")
        )
        async def commands(message: Message):
            parts = (message.text or "").split()
            action = parts[0].split("@")[0][1:]
            await self.navigate(message.from_user.id, action, parts[1] if len(parts) > 1 else None)

        @self.router.message(Command("restart", "start_container", "maintenance"))
        async def mutations(message: Message):
            if not self.admin(message.from_user.id):
                await message.answer("Действие доступно только администратору")
                return
            parts = (message.text or "").split()
            if len(parts) != 3:
                await message.answer(
                    "Нужны имя сервиса и компонент; для maintenance — имя и срок 30m или off."
                )
                return
            action = parts[0].split("@")[0][1:]
            await self.prepare_action(message.from_user.id, action, parts[1], parts[2])

        @self.router.message(F.text)
        async def menu_message(message: Message):
            text = (message.text or "").strip()
            value = self.menu_routes.get(text)
            if value:
                await self.route_menu(message.from_user.id, value)
            else:
                await message.answer(
                    "Выберите действие на клавиатуре или отправьте /help.",
                    reply_markup=await self.current_menu(message.from_user.id),
                )

        @self.router.callback_query()
        async def callback(query: CallbackQuery):
            # Every callback already passed the same authorization gate as text commands.
            value = query.data or ""
            await query.answer()
            if value.startswith("confirm:"):
                if not self.admin(query.from_user.id):
                    return
                payload = await self.engine.db.confirm(value.split(":", 1)[1], query.from_user.id)
                if not payload:
                    await self.send_private(query.from_user.id, "Подтверждение истекло или уже использовано")
                    return
                self.spawn(self.execute_action(query.from_user.id, payload))
            elif value.startswith("cancel:"):
                await self.engine.db.execute(
                    "DELETE FROM confirmations WHERE token=? AND user_id=?",
                    (value.split(":", 1)[1], query.from_user.id),
                )
                await self.send_private(query.from_user.id, "Действие отменено")
            elif value.startswith(("action:", "nav:", "incident:")):
                await self.discard_callback_message(query)
                await self.route_menu(query.from_user.id, value)

    async def navigate(self, user_id, action, target=None):
        if target is not None and action in {
            "status",
            "check",
            "hosts",
            "services",
            "logs",
            "restart",
            "start",
        }:
            resolved = self.resolve_target(target)
            if resolved is None:
                await self.send_private(user_id, "Неизвестный сервис или сервер")
                return
            target = resolved
        if action == "menu":
            await self.send_private(user_id, "Выберите действие:")
        elif action == "help":
            await self.send_private(
                user_id,
                "Проверки выполняются каждые 5 минут. «Состояние» показывает последний снимок, "
                "«Проверить сейчас» запускает свежий цикл и всегда присылает отчёт.\n"
                "CPU/RAM и свободное место собираются по серверу.\n"
                "/logout — выход и отключение уведомлений.",
            )
        elif action in {"status", "check"}:
            if action == "check":
                await self.send_private(user_id, "🚀 Выполняю проверку…")
                self.spawn(self.manual_check(user_id, target))
            else:
                await self.send_report(user_id, await self.engine.latest(), target)
        elif action in {"hosts", "services", "logs"}:
            if target is None:
                prompt, markup = self.selection_message(action)
                await self.send_private(user_id, prompt, markup)
                return
            report = await self.engine.latest()
            if action == "logs" and target in self.config.services:
                self.spawn(self.show_logs(user_id, target))
            elif report and action == "hosts" and target in report["hosts"]:
                await self.send_report(user_id, report, target)
            elif report and action == "services" and target in report["services"]:
                await self.send_report(
                    user_id,
                    report,
                    target,
                    markup=self.service_action_keyboard(target, admin=self.admin(user_id)),
                )
            else:
                icon = {"hosts": "🗄️", "services": "⚙️", "logs": "⚠️"}[action]
                await self.send_private(user_id, f"{icon} Данных пока нет. Выполните /check.")
        elif action in {"restart", "start"}:
            if not self.admin(user_id):
                await self.send_private(user_id, "Действие доступно только администратору")
                return
            cfg = self.config.services.get(target)
            if not cfg:
                await self.send_private(user_id, "Неизвестный сервис")
                return
            components = (
                cfg.recovery.manual_restart_services
                if action == "restart"
                else cfg.recovery.manual_start_services
            )
            if not components:
                await self.send_private(user_id, "Для сервиса нет разрешённых действий")
                return
            callback_action = "restart" if action == "restart" else "start_container"
            prompt = (
                "Выберите компонент для перезапуска"
                if action == "restart"
                else "Выберите компонент для запуска"
            )
            await self.send_private(
                user_id,
                prompt,
                inline_keyboard(
                    [
                        [
                            (component, f"action:{callback_action}:{target}:{component}")
                            for component in components
                        ]
                    ]
                ),
            )
        elif action == "incidents":
            offset = int(target) if target and target.isdigit() else 0
            rows = await self.engine.db.rows(
                "SELECT * FROM incidents ORDER BY (closed IS NULL) DESC, updated DESC LIMIT 10 OFFSET ?",
                (offset,),
            )
            if not rows:
                text = "🕘 Инцидентов нет." if offset == 0 else "Больше инцидентов нет."
                await self.send_private(user_id, text)
                return
            buttons = [[(f"#{row['id']}", f"incident:{row['id']}") for row in rows]]
            if len(rows) == 10:
                buttons.append([("Показать ещё", f"nav:incidents:{offset + 10}")])
            await self.send_html(
                user_id,
                incident_list_text(
                    rows,
                    self.config.monitor.report_timezone,
                    self.scope_labels,
                    active_count=await self.active_incident_count(),
                ),
                inline_keyboard(buttons),
            )
        elif action == "notifications":
            user = await self.engine.db.user(user_id, self.engine.auth_version)
            if user:
                subscribed = not user["subscribed"]
                await self.engine.db.execute(
                    "UPDATE users SET subscribed=? WHERE user_id=?", (int(subscribed), user_id)
                )
                await self.send_private(
                    user_id,
                    f"{'🔔' if subscribed else '🔕'} Оповещения {'включены' if subscribed else 'отключены'}",
                )

    async def manual_check(self, user_id, target):
        try:
            report = await self.engine.check(f"вручную · user {user_id}")
            await self.send_report(user_id, report, target, icon="🚀")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self.send_private(
                user_id, f"⚠️ Проверка не завершена ({type(exc).__name__}); повторите позже."
            )

    async def show_logs(self, user_id, name):
        await self.send_private(user_id, "⚠️ Проверяю логи…")
        try:
            result = await self.engine.check_logs(name)
            if result.get("disabled"):
                await self.send_private(user_id, "⚠️ Проверка логов отключена в настройках.")
                return
            if result.get("errors") and not result.get("files"):
                await self.send_private(user_id, "⚠️ Логи недоступны: " + "; ".join(result["errors"][:3]))
                return
            text = log_check_html(
                self.config.services[name],
                result,
                self.config.monitor.report_timezone,
            )
            title = self.config.services[name].title
            safe_title = re.sub(r"[^0-9A-Za-z_.-]+", "_", title).strip("._") or name
            day = datetime.now(ZoneInfo(self.config.monitor.report_timezone)).strftime("%Y-%m-%d")
            unique = len(result.get("unique") or [])
            caption = (
                f"⚠️ {title}\nПроверка логов\nЗаписей: {result.get('total', 0)}\nУникальных типов: {unique}"
            )
            if result.get("errors"):
                caption += f"\nОшибок чтения: {len(result['errors'])}"
            await self.send_document(user_id, f"{safe_title}_{day}.html", text.encode("utf-8"), caption)
        except Exception as exc:
            await self.send_private(user_id, f"⚠️ Логи недоступны ({type(exc).__name__})")

    async def prepare_action(self, user_id, action, name, argument):
        if not self.admin(user_id):
            return
        if action == "maintenance":
            if name.startswith("host:"):
                resolved = self.resolve_host(name.split(":", 1)[1])
                if resolved:
                    name = "host:" + resolved
            else:
                resolved = self.resolve_service(name)
                if resolved:
                    name = resolved
            scope = name if name.startswith("host:") else "service:" + name
            valid = {
                *("host:" + item for item in self.config.hosts),
                *("service:" + item for item in self.config.services),
            }
            if scope not in valid or not (
                argument == "off" or argument.endswith("m") and argument[:-1].isdigit()
            ):
                await self.send_private(user_id, "Используйте /maintenance <сервис или host:имя> <30m|off>")
                return
            minutes = 0 if argument == "off" else int(argument[:-1])
            if minutes < 0 or minutes > 1440:
                await self.send_private(user_id, "Максимальный срок обслуживания — 1440 минут")
                return
            payload = {"action": action, "scope": scope, "minutes": minutes}
            prompt = f"🔧 {scope}: {'выключить обслуживание' if not minutes else f'обслуживание на {minutes} минут'}?"
        else:
            resolved = self.resolve_service(name)
            if resolved:
                name = resolved
            cfg = self.config.services.get(name)
            kind = "start" if action == "start_container" else "restart"
            if not cfg or argument not in getattr(cfg.recovery, "manual_" + kind + "_services", []):
                await self.send_private(user_id, "Компонент не разрешён для этого действия")
                return
            report = await self.engine.latest()
            if not report or time.time() - report["finished"] > self.config.monitor.interval_seconds + 90:
                await self.send_private(user_id, "Сначала выполните свежую /check")
                return
            containers = [c for c in report["services"][name]["containers"] if c["service"] == argument]
            if len(containers) != 1:
                await self.send_private(user_id, "Нужен ровно один существующий контейнер этого компонента")
                return
            container = containers[0]
            payload = {
                "action": kind,
                "name": name,
                "component": argument,
                "container_id": container["id"],
                "expected_started_at": container["started_at"],
            }
            prompt = (
                f"♻️ Подтвердить {kind}?\nСервер: {cfg.host}\nПроект: {cfg.compose.project_name}\n"
                f"Компонент: {argument}\nТекущие запросы могут прерваться. После действия проверю результат."
            )
        token = uuid.uuid4().hex
        await self.engine.db.execute(
            "INSERT INTO confirmations VALUES(?,?,?,?)",
            (token, user_id, time.time() + 60, json.dumps(payload)),
        )
        await self.send_private(
            user_id,
            prompt + "\nПодтверждение действует 60 секунд.",
            inline_keyboard([[("Подтвердить", "confirm:" + token), ("Отмена", "cancel:" + token)]]),
        )

    async def execute_action(self, user_id, payload):
        if not self.admin(user_id) or not await self.engine.db.user(user_id, self.engine.auth_version):
            return
        try:
            if payload["action"] == "maintenance":
                await self.engine.db.set_maintenance(
                    payload["scope"], time.time() + payload["minutes"] * 60, user_id
                )
                await self.send_private(user_id, "✅ Режим обслуживания обновлён")
            else:
                await self.send_private(user_id, "♻️ Действие принято. Проверяю состояние контейнера…")
                result = await self.engine.perform_action(
                    payload["name"],
                    payload["component"],
                    payload["action"],
                    payload["container_id"],
                    payload["expected_started_at"],
                    requester=user_id,
                )
                await self.send_private(user_id, result["detail"])
        except ActionDenied as exc:
            await self.send_private(user_id, "Действие не выполнено: " + str(exc))
        except Exception as exc:
            await self.send_private(
                user_id, f"⚠️ Действие не подтверждено ({type(exc).__name__}). Проверьте отчёт."
            )

    async def notification_document(self, row):
        """Build the HTML report matching the scope and report of a queued notification."""
        report = None
        if row["report_id"] is not None:
            rows = await self.engine.db.rows(
                "SELECT report FROM check_runs WHERE id=? AND report IS NOT NULL",
                (row["report_id"],),
            )
            if rows:
                try:
                    report = json.loads(rows[0]["report"])
                except (TypeError, ValueError):
                    report = None
        if not report:
            report = await self.engine.latest()
        if not report:
            return None
        scope_kind, _, name = (row["scope"] or "").partition(":")
        kind = target = None
        if scope_kind == "host" and name in self.config.hosts:
            kind, target = "host", name
        elif scope_kind == "service" and name in self.config.services:
            kind, target = "service", name
        html = report_html(
            report,
            self.config.monitor.report_timezone,
            self.config.monitor.interval_seconds,
            target,
            active_incidents=await self.active_incident_count(),
        )
        if kind == "host":
            label = report.get("hosts", {}).get(target, {}).get("title", target)
            safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", str(label)).strip("._") or "server"
            filename = f"{safe}_server_{report['id']}.html"
            heading = f"{label} — сервер"
        elif kind == "service":
            label = report.get("services", {}).get(target, {}).get("title", target)
            safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", str(label)).strip("._") or "service"
            filename = f"{safe}_service_{report['id']}.html"
            heading = f"{label} — сервис"
        else:
            filename = f"o3go_monitor_report_{report['id']}.html"
            heading = "O3GO Monitor — общий отчёт"
        caption = (
            f"📎 HTML-отчёт · {heading}\n"
            f"Проверка #{report['id']} · "
            f"{stamp(report['finished'], self.config.monitor.report_timezone)}"
        )
        return filename, html.encode("utf-8"), caption

    async def outbox(self):
        while True:
            try:
                rows = await self.engine.db.rows(
                    "SELECT * FROM notification_outbox WHERE sent IS NULL AND next_attempt<=? ORDER BY id LIMIT 20",
                    (time.time(),),
                )
                for row in rows:
                    user = await self.engine.db.user(row["user_id"], self.engine.auth_version)
                    if not user or not user["subscribed"]:
                        await self.engine.db.execute(
                            "DELETE FROM notification_outbox WHERE id=?", (row["id"],)
                        )
                        continue
                    try:
                        parse_mode = "HTML" if "<pre>" in row["text"] else None
                        parts = (
                            list(chunk_html(row["text"], 3000))
                            if parse_mode == "HTML"
                            else [row["text"][:3000]]
                        )
                        message = None
                        for part in parts:
                            message = await self.bot.send_message(
                                user["chat_id"], part, parse_mode=parse_mode
                            )
                        document = await self.notification_document(row)
                        if document:
                            filename, data, caption = document
                            await self.bot.send_document(
                                chat_id=user["chat_id"],
                                document=BufferedInputFile(data, filename=filename),
                                caption=caption,
                                reply_to_message_id=message.message_id,
                                request_timeout=120,
                            )
                        await self.engine.db.execute(
                            "UPDATE notification_outbox SET sent=?,telegram_message_id=? WHERE id=?",
                            (time.time(), message.message_id, row["id"]),
                        )
                    except TelegramForbiddenError:
                        await self.engine.db.execute(
                            "UPDATE users SET subscribed=0 WHERE user_id=?", (user["user_id"],)
                        )
                    except Exception as exc:
                        delay = (
                            exc.retry_after
                            if isinstance(exc, TelegramRetryAfter)
                            else min(1800, 5 * 2 ** min(row["attempts"], 8))
                        )
                        await self.engine.db.execute(
                            "UPDATE notification_outbox SET attempts=attempts+1,next_attempt=? WHERE id=?",
                            (time.time() + delay, row["id"]),
                        )
                    await asyncio.sleep(0.1)
            except asyncio.CancelledError:
                raise
            except Exception:
                # Never log Telegram request URLs, update objects, or credentials.
                pass
            await asyncio.sleep(5)

    async def run(self):
        scheduler = asyncio.create_task(self.engine.scheduler())
        outbox = asyncio.create_task(self.outbox())
        try:
            await self.dispatcher.start_polling(
                self.bot,
                handle_signals=True,
                close_bot_session=False,
                allowed_updates=["message", "callback_query"],
            )
        finally:
            tasks = [scheduler, outbox, *self.tasks]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self.engine.close()
            await self.bot.session.close()
