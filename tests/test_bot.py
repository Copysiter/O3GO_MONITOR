import asyncio
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest
from aiogram import Bot
from aiogram.client.session.base import BaseSession
from aiogram.exceptions import TelegramRetryAfter
from aiogram.methods import AnswerCallbackQuery, DeleteMessage, SendDocument, SendMessage
from aiogram.types import InlineKeyboardMarkup, Message, ReplyKeyboardMarkup, ReplyKeyboardRemove, Update

from o3go_monitor.bot import TelegramApp, menu_keyboard
from o3go_monitor.engine import Engine


class Session(BaseSession):
    def __init__(self):
        super().__init__()
        self.calls = []

    async def close(self):
        pass

    async def make_request(self, bot, method, timeout=None):
        self.calls.append(method)
        if isinstance(method, SendMessage):
            return Message(
                message_id=len(self.calls),
                date=datetime.now(timezone.utc),
                chat={"id": method.chat_id, "type": "private"},
                text=method.text,
            )
        if isinstance(method, SendDocument):
            return Message(
                message_id=len(self.calls),
                date=datetime.now(timezone.utc),
                chat={"id": method.chat_id, "type": "private"},
                caption=method.caption,
            )
        if isinstance(method, (DeleteMessage, AnswerCallbackQuery)):
            return True
        raise AssertionError(type(method))

    async def stream_content(self, *args, **kwargs):
        yield b""


def update(text, user_id=42, group=False):
    return Update.model_validate(
        {
            "update_id": int(time.time() * 1000),
            "message": {
                "message_id": 1,
                "date": int(time.time()),
                "from": {"id": user_id, "is_bot": False, "first_name": "Test"},
                "chat": {"id": user_id, "type": "group" if group else "private"},
                "text": text,
                "entities": [{"type": "bot_command", "offset": 0, "length": len(text.split()[0])}]
                if text.startswith("/")
                else [],
            },
        }
    )


def callback_update(data, user_id=42):
    message = update("/status", user_id=user_id).message.model_dump(by_alias=True)
    return Update.model_validate(
        {
            "update_id": 2,
            "callback_query": {
                "id": "callback-test",
                "from": {"id": user_id, "is_bot": False, "first_name": "Test"},
                "message": message,
                "chat_instance": "test",
                "data": data,
            },
        }
    )


async def test_login_gate_private_only_logout_and_password_deletion(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    app = TelegramApp(engine)
    await app.bot.session.close()
    session = Session()
    app.bot = Bot(config.telegram.token.get_secret_value(), session=session)
    try:
        await app.dispatcher.feed_update(app.bot, update("/status"))
        assert "/login" in session.calls[-1].text
        await app.dispatcher.feed_update(app.bot, update("/login test-bot-password", group=True))
        assert not await db.user(42, engine.auth_version)
        await app.dispatcher.feed_update(app.bot, update("/login test-bot-password"))
        assert await db.user(42, engine.auth_version)
        assert any(isinstance(c, DeleteMessage) for c in session.calls)
        assert all("test-bot-password" not in getattr(c, "text", "") for c in session.calls)
        await app.dispatcher.feed_update(app.bot, update("/logout"))
        assert not await db.user(42, engine.auth_version)
        assert isinstance(session.calls[-1].reply_markup, ReplyKeyboardRemove)
    finally:
        await app.bot.session.close()
        await engine.close()


@pytest.fixture
async def menu_app(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    app = TelegramApp(engine)
    await app.bot.session.close()
    session = Session()
    app.bot = Bot(config.telegram.token.get_secret_value(), session=session)
    try:
        yield app, session
    finally:
        await asyncio.gather(*list(app.tasks), return_exceptions=True)
        await app.bot.session.close()
        await engine.close()


async def test_reply_menu_authorization_and_service_navigation(menu_app, db):
    app, session = menu_app
    await app.dispatcher.feed_update(app.bot, update("⚙️ Сервисы"))
    assert "/login" in session.calls[-1].text
    assert isinstance(session.calls[-1].reply_markup, ReplyKeyboardRemove)
    await app.dispatcher.feed_update(app.bot, update("/login test-bot-password"))
    menu = session.calls[-1].reply_markup
    assert isinstance(menu, ReplyKeyboardMarkup) and menu.resize_keyboard and menu.is_persistent
    report = await app.engine.check()
    await app.dispatcher.feed_update(app.bot, update("⚙️ Сервисы"))
    assert session.calls[-1].text.startswith("⚙️ Выберите сервис")
    choices = session.calls[-1].reply_markup
    assert isinstance(choices, InlineKeyboardMarkup)
    assert len(choices.inline_keyboard) == 1
    assert [button.text for button in choices.inline_keyboard[0]] == [
        "o3go_stat",
        "o3go_wa",
        "o3go_camp",
    ]
    assert choices.inline_keyboard[0][0].text == "o3go_stat"
    assert choices.inline_keyboard[0][0].callback_data == "nav:services:o3go"
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, callback_update(choices.inline_keyboard[0][0].callback_data))
    assert any(isinstance(call, DeleteMessage) for call in session.calls)
    document = session.calls[-1]
    assert isinstance(document, SendDocument)
    assert document.document.filename == f"o3go_stat_service_{report['id']}.html"
    assert document.caption.startswith("⚙️ o3go_stat — сервис")
    html = document.document.data.decode("utf-8")
    assert '<html lang="ru" data-theme="dark">' in html
    assert "o3go_stat" in html
    assert "stats_cloud" in html
    assert '<div class="check-name">api</div>' in html
    assert '<div class="check-name">web</div>' in html
    actions = document.reply_markup
    assert isinstance(actions, InlineKeyboardMarkup)
    assert not any(
        isinstance(call, SendMessage) and isinstance(call.reply_markup, ReplyKeyboardMarkup)
        for call in session.calls
    )
    assert [button.text for button in actions.inline_keyboard[0]] == [
        "Проверить",
        "Проверка логов",
        "Перезапустить",
        "Запустить",
    ]
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, callback_update("nav:restart:o3go"))
    assert any(isinstance(call, DeleteMessage) for call in session.calls)
    components = session.calls[-1].reply_markup
    assert isinstance(components, InlineKeyboardMarkup)
    assert [button.callback_data for button in components.inline_keyboard[0]] == [
        "action:restart:o3go:api",
        "action:restart:o3go:web",
    ]
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, callback_update("action:restart:o3go:api"))
    assert isinstance(session.calls[-1].reply_markup, InlineKeyboardMarkup)
    assert len(await db.rows("SELECT * FROM confirmations")) == 1
    await app.dispatcher.feed_update(app.bot, update("/start"))
    assert session.calls[-1].reply_markup == menu


async def test_status_button_and_manual_check_deliver_html_report(menu_app, db):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    await app.dispatcher.feed_update(app.bot, update("🚀 Проверить сейчас"))
    await asyncio.gather(*list(app.tasks))
    sent = [call for call in session.calls if isinstance(call, SendMessage)]
    documents = [call for call in session.calls if isinstance(call, SendDocument)]
    assert len(sent) == 1 and sent[0].text == "🚀 Выполняю проверку…"
    assert len(documents) == 1
    document = documents[0]
    report = await app.engine.latest()
    assert document.document.filename == f"o3go_monitor_report_{report['id']}.html"
    assert document.caption.startswith(f"🚀 O3GO Monitor — проверка #{report['id']}")
    html = document.document.data.decode("utf-8")
    assert f"Проверка #{report['id']}" in html
    assert "o3go_stat" in html and "o3go_wa" in html and "o3go_camp" in html
    assert "stats_cloud" in html and "camp_cloud" in html
    assert "Серверы" in html and "Сервисы" in html
    assert "HTTP" in html and "данные на момент проверки" in html
    assert isinstance(document.reply_markup, ReplyKeyboardMarkup)
    previous = document.document.data
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, update("💾 Последний отчет"))
    assert len(session.calls) == 1
    assert isinstance(session.calls[0], SendDocument)
    assert session.calls[0].document.data == previous
    assert session.calls[0].caption.startswith("💾 O3GO Monitor — проверка #")
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, update("/status"))
    assert len(session.calls) == 1
    assert isinstance(session.calls[0], SendDocument)
    assert session.calls[0].document.data == previous


async def test_hosts_and_logs_start_with_inline_selectors(menu_app, db):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    await app.dispatcher.feed_update(app.bot, update("🗄️ Серверы"))
    assert session.calls[-1].text.startswith("🗄️ Выберите сервер")
    markup = session.calls[-1].reply_markup
    assert isinstance(markup, InlineKeyboardMarkup)
    assert [button.text for button in markup.inline_keyboard[0]] == ["stats_cloud", "camp_cloud"]
    assert markup.inline_keyboard[0][0].callback_data == "nav:hosts:stat"
    await app.dispatcher.feed_update(app.bot, update("⚠️ Проверка логов"))
    assert session.calls[-1].text.startswith("⚠️ Выберите сервис для проверки логов")
    markup = session.calls[-1].reply_markup
    assert isinstance(markup, InlineKeyboardMarkup)
    assert [button.text for button in markup.inline_keyboard[0]] == [
        "o3go_stat",
        "o3go_wa",
        "o3go_camp",
    ]
    assert markup.inline_keyboard[0][0].callback_data == "nav:logs:o3go"


def test_display_names_resolve_to_internal_ids(menu_app):
    app, _session = menu_app
    assert app.resolve_service("o3go_stat") == "o3go"
    assert app.resolve_service("o3go_camp") == "o3go_campaigner"
    assert app.resolve_host("stats_cloud") == "stat"
    assert app.resolve_host("camp_cloud") == "campaigner"
    assert app.resolve_target("o3go_wa") == "o3go_wa"
    assert app.resolve_target("неизвестно") is None


def test_main_menu_labels_follow_notification_state():
    assert [[button.text for button in row] for row in menu_keyboard(True).keyboard] == [
        ["💾 Последний отчет", "🚀 Проверить сейчас"],
        ["🗄️ Серверы", "⚙️ Сервисы"],
        ["⚠️ Проверка логов", "🔕 Откл. оповещение"],
    ]
    assert [[button.text for button in row] for row in menu_keyboard(False).keyboard] == [
        ["💾 Последний отчет", "🚀 Проверить сейчас"],
        ["🗄️ Серверы", "⚙️ Сервисы"],
        ["⚠️ Проверка логов", "🔔 Вкл. оповещение"],
    ]
    labels = [button.text for row in menu_keyboard(True).keyboard for button in row]
    assert "🕘 Инциденты" not in labels
    assert "❓ Помощь" not in labels


async def test_notifications_button_label_tracks_subscription(menu_app, db):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    await app.dispatcher.feed_update(app.bot, update("🔕 Откл. оповещение"))
    assert not (await db.user(42, app.engine.auth_version))["subscribed"]
    assert session.calls[-1].text == "🔕 Оповещения отключены"
    assert "🔔 Вкл. оповещение" in [
        button.text for row in session.calls[-1].reply_markup.keyboard for button in row
    ]
    await app.dispatcher.feed_update(app.bot, update("🔔 Вкл. оповещение"))
    assert (await db.user(42, app.engine.auth_version))["subscribed"]
    assert session.calls[-1].text == "🔔 Оповещения включены"
    assert "🔕 Откл. оповещение" in [
        button.text for row in session.calls[-1].reply_markup.keyboard for button in row
    ]


async def test_download_logs_sends_html_document_without_saving(menu_app, db, remote):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    ts = time.time()
    remote.log_result = {
        "complete": True,
        "files": [{"component": "api", "name": "app.log", "bytes": 1234, "records": 2}],
        "errors": [],
        "bytes_read": 1234,
        "total": 2,
        "levels": {"ERROR": 2},
        "unique": [
            {
                "level": "ERROR",
                "component": "api",
                "event_code": "010306",
                "event_name": "TASK.PUBLISH.FAILED",
                "message": "Operation failed",
                "traceback": "Traceback: boom",
                "exception": "ValueError",
                "error_type": "HTTPException",
                "error_code": "E1",
                "error_msg": "HTTP request processing failed",
                "http_status": "422",
                "cause_types": "",
                "count": 2,
                "first_ts": ts,
                "last_ts": ts + 1,
            }
        ],
    }
    await app.show_logs(42, "o3go")
    assert session.calls[0].text == "⚠️ Проверяю логи…"
    documents = [call for call in session.calls if isinstance(call, SendDocument)]
    assert len(documents) == 1, [getattr(call, "text", None) for call in session.calls]
    document = documents[0].document
    day = datetime.now(ZoneInfo(app.config.monitor.report_timezone)).strftime("%Y-%m-%d")
    assert document.filename == f"o3go_stat_{day}.html"
    assert documents[0].caption.startswith("⚠️ o3go_stat")
    text = document.data.decode("utf-8")
    assert text.startswith("<!doctype html>")
    assert '<html lang="ru" data-theme="dark">' in text
    assert "<style>" in text
    assert "O3GO Monitor" in text
    assert "Проверка логов" in text
    assert "o3go_stat" in text
    assert "Operation failed" in text
    assert "<dt>Код события</dt><dd>010306</dd>" in text
    assert "Traceback: boom" in text
    assert "<dt>extra.error.msg</dt><dd>HTTP request processing failed</dd>" in text
    assert "Повторов: 2" in text
    assert "Уникальных типов" in text
    assert '<div class="stat-value">1</div>' in text
    assert documents[0].caption.endswith("Уникальных типов: 1")
    tables = await db.rows("SELECT name FROM sqlite_master WHERE name IN ('log_events','log_cursors')")
    assert not tables


async def test_scheduled_check_does_not_read_logs(menu_app, remote):
    app, _session = menu_app
    await app.engine.check()
    assert not any(operation == "logs" for _host, operation, _payload in remote.calls)
    report = await app.engine.latest()
    assert all("logs" not in service for service in report["services"].values())


async def test_reply_actions_cannot_bypass_admin_check(menu_app, db, remote):
    app, session = menu_app
    await db.login(1, 99, 99, app.engine.auth_version, time.time() + 100, True)
    await app.dispatcher.feed_update(app.bot, update("♻️ Перезапустить o3go / api", user_id=99))
    assert "администратору" in session.calls[-1].text
    assert not await db.rows("SELECT * FROM confirmations")
    assert not remote.calls


async def test_reply_incident_pagination(menu_app, db):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    for index in range(12):
        await db.execute(
            "INSERT INTO incidents(scope,category,severity,detail,opened,updated) VALUES(?,?,?,?,?,?)",
            (f"scope-{index}", "test", 1, f"Incident {index}", time.time(), time.time() + index),
        )
    await app.dispatcher.feed_update(app.bot, update("/incidents"))
    markup = session.calls[-1].reply_markup
    assert isinstance(markup, InlineKeyboardMarkup)
    buttons = [button for row in markup.inline_keyboard for button in row]
    assert len(markup.inline_keyboard[0]) == 10
    assert any(button.callback_data == "incident:12" for button in buttons)
    pager = next(button for button in buttons if button.text == "Показать ещё")
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, callback_update(pager.callback_data))
    assert any(isinstance(call, DeleteMessage) for call in session.calls)
    assert "scope-1 — test" in session.calls[-1].text
    assert "scope-0 — test" in session.calls[-1].text
    assert "#12" not in session.calls[-1].text
    session.calls.clear()
    await app.dispatcher.feed_update(app.bot, callback_update("incident:12"))
    assert any(isinstance(call, DeleteMessage) for call in session.calls)
    assert "Incident 11" in session.calls[-1].text


async def test_report_retries_rate_limit_and_stops_after_logout(menu_app, db):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    original = session.make_request
    attempts = 0

    async def limited(bot, method, timeout=None):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise TelegramRetryAfter(method=method, message="rate limit", retry_after=0)
        result = await original(bot, method, timeout)
        await db.logout(42)
        return result

    session.make_request = limited
    await app.send_private(42, ["First card", "Second card"])
    assert attempts == 2
    assert [call.text for call in session.calls] == ["First card"]


async def test_non_admin_cannot_mutate(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    app = TelegramApp(engine)
    await app.bot.session.close()
    session = Session()
    app.bot = Bot(config.telegram.token.get_secret_value(), session=session)
    await db.login(1, 99, 99, engine.auth_version, time.time() + 100, True)
    try:
        await app.dispatcher.feed_update(app.bot, update("/restart o3go api", user_id=99))
        assert "администратору" in session.calls[-1].text
        assert not remote.calls
    finally:
        await app.bot.session.close()
        await engine.close()


async def test_cancel_invalidates_confirmation(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    app = TelegramApp(engine)
    await app.bot.session.close()
    session = Session()
    app.bot = Bot(config.telegram.token.get_secret_value(), session=session)
    await db.login(1, 42, 42, engine.auth_version, time.time() + 100, True)
    try:
        await app.prepare_action(42, "maintenance", "o3go", "30m")
        buttons = session.calls[-1].reply_markup.inline_keyboard[0]
        confirm_data, cancel_data = buttons[0].callback_data, buttons[1].callback_data

        def callback(data):
            message = update("/status").message.model_dump(by_alias=True)
            return Update.model_validate(
                {
                    "update_id": 2,
                    "callback_query": {
                        "id": "callback-test",
                        "from": message["from"],
                        "message": message,
                        "chat_instance": "test",
                        "data": data,
                    },
                }
            )

        await app.dispatcher.feed_update(app.bot, callback(cancel_data))
        assert not await db.rows("SELECT * FROM confirmations")
        await app.dispatcher.feed_update(app.bot, callback(confirm_data))
        assert "истекло" in session.calls[-1].text
        assert not await db.maintenance("service:o3go")
    finally:
        await app.bot.session.close()
        await engine.close()


async def run_outbox_once(app, db, timeout=2.0):
    task = asyncio.create_task(app.outbox())
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not await db.rows("SELECT 1 FROM notification_outbox WHERE sent IS NULL"):
                return
            await asyncio.sleep(0.01)
        raise AssertionError("outbox did not send the notification")
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


async def test_outbox_attaches_service_html_to_notification(menu_app, db, remote):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    remote.unhealthy.add(("o3go", "api"))
    report = await app.engine.check()
    row = (await db.rows("SELECT * FROM notification_outbox"))[0]
    assert row["scope"] == "service:o3go"
    await run_outbox_once(app, db)
    documents = [call for call in session.calls if isinstance(call, SendDocument)]
    assert len(documents) == 1
    document = documents[0]
    assert document.document.filename == f"o3go_stat_service_{report['id']}.html"
    assert "HTML-отчёт" in document.caption and "o3go_stat — сервис" in document.caption
    html = document.document.data.decode("utf-8")
    assert f"Проверка #{report['id']}" in html
    assert '<div class="check-name">api</div>' in html
    assert "o3go_wa" not in html
    assert (await db.rows("SELECT sent FROM notification_outbox"))[0]["sent"] is not None


async def test_outbox_attaches_host_html_to_notification(menu_app, db, remote):
    app, session = menu_app
    await db.login(1, 42, 42, app.engine.auth_version, time.time() + 100, True)
    remote.unavailable.add("stat")
    report = await app.engine.check()
    row = (await db.rows("SELECT * FROM notification_outbox"))[0]
    assert row["scope"] == "host:stat"
    await run_outbox_once(app, db)
    documents = [call for call in session.calls if isinstance(call, SendDocument)]
    assert len(documents) == 1
    document = documents[0]
    assert document.document.filename == f"stats_cloud_server_{report['id']}.html"
    assert "HTML-отчёт" in document.caption and "stats_cloud — сервер" in document.caption
    html = document.document.data.decode("utf-8")
    assert f"Проверка #{report['id']}" in html
    assert "stats_cloud" in html
    assert "camp_cloud" not in html
