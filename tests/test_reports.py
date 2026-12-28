import re
import time
from html import unescape

import pytest

from o3go_monitor.engine import Engine
from o3go_monitor.reports import (
    CODE_WIDTH,
    chunk_html,
    chunks,
    converted_sizes,
    host_text,
    log_check_html,
    report_html,
    report_messages,
    size,
)

TAG_RE = re.compile(r"<[^>]+>")
PRE_RE = re.compile(r"<pre>(.*?)</pre>", re.S)


def visible(message):
    return unescape(TAG_RE.sub("", message))


@pytest.fixture
async def report(config, db, remote, http):
    engine = Engine(config, db, remote, http)
    try:
        yield await engine.check()
    finally:
        await engine.close()


def test_report_has_separate_host_and_service_cards(report):
    messages = report_messages(report)
    assert len(messages) == 6
    assert messages[0].startswith("📊 O3GO Monitor\nПроверка #")
    assert "Все сервисы в норме." in visible(messages[0])
    for status in (
        "o3go_stat: OK — в норме",
        "o3go_wa: OK — в норме",
        "o3go_camp: OK — в норме",
    ):
        assert status in visible(messages[0])
    assert "🖥 stats_cloud" in visible(messages[1])
    assert "Сервис: o3go_stat" in visible(messages[2])
    assert "Сервис: o3go_wa" in visible(messages[3])
    assert "Сервис: o3go_camp" in visible(messages[5])
    assert "Сервер: stats_cloud\nСервис: o3go_stat" in visible(messages[2])
    for message in messages[1:]:
        assert f"Проверка #{report['id']}" in message
        assert "<pre>" in message
        assert len(message.encode("utf-16-le")) // 2 <= 3000
    assert "HTTP-проверки (порог 1000 мс)" in visible(messages[2])
    assert "api" in visible(messages[2]) and "web" in visible(messages[2])
    assert "ожидание диска (iowait)" in visible(messages[1])
    assert "подкачка (swap)" in visible(messages[1])


def test_report_html_is_a_styled_dashboard(report):
    html = report_html(report, active_incidents=2)
    assert html.startswith("<!doctype html>")
    assert '<html lang="ru" data-theme="dark">' in html
    assert "@font-face" in html and "Onest" in html
    assert "<script" not in html
    assert f"Проверка #{report['id']}" in html
    assert "Все сервисы в норме" in html
    assert "stats_cloud" in html and "o3go_stat" in html and "o3go_wa" in html
    assert ">api<" in html and ">web<" in html and "HTTP 200" in html
    assert "Контейнеры" in html and "Открытых инцидентов" in html
    assert '<div class="stat-value">2</div>' in html


def test_report_html_filters_targets_and_escapes_values(report):
    report["finished"] = time.time() - 1000
    report["services"]["o3go_wa"]["title"] = "<script>alert(1)</script>"
    html = report_html(report, target="o3go_wa", interval=300)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Данные устарели" in html
    assert "1 / 1" in html
    assert "o3go_stat" not in html
    assert "camp_cloud" not in html


def test_code_block_lines_do_not_scroll_horizontally(report):
    for message in report_messages(report):
        for block in PRE_RE.findall(message):
            for line in unescape(block).splitlines():
                assert len(line) <= CODE_WIDTH
        assert message.count("<pre>") == message.count("</pre>")


def test_target_filter_and_staleness_apply_to_each_card(report):
    report["finished"] = time.time() - 1000
    messages = report_messages(report, target="o3go_wa")
    assert len(messages) == 3
    assert all("Данные устарели" in message for message in messages)
    assert not any("Сервис: o3go_stat" in message or "camp_cloud" in message for message in messages)
    assert len(report_messages(report, target="stat")) == 4
    assert len(report_messages(None)) == 1


def test_unknown_containers_are_not_reported_as_zero_healthy(report):
    report["services"]["o3go"].update(container_known=False, healthy_count=0, containers=[])
    text = visible("\n".join(report_messages(report, target="o3go")))
    assert "Состояние контейнеров неизвестно." in text
    assert "обязательные healthy: 0 из 6" not in text
    assert "нет данных" in text


def test_legacy_logs_field_is_ignored_by_report(report):
    report["services"]["o3go"]["logs"] = {
        "complete": False,
        "errors": ["Лимит чтения"],
        "latest": {"ts": time.time(), "component": "api", "level": "ERROR", "message": "old log"},
    }
    messages = report_messages(report, target="o3go")
    text = visible("\n".join(messages))
    assert "Лимит чтения" not in text
    assert "old log" not in text
    for message in messages:
        assert len(message.encode("utf-16-le")) // 2 <= 3000
        assert message.count("<pre>") == message.count("</pre>")


def test_message_split_counts_emoji_without_breaking_codepoints():
    text = "🛑" * 4000
    parts = list(chunks(text))
    assert "".join(parts) == text
    assert all(len(part.encode("utf-16-le")) // 2 <= 3000 for part in parts)


def test_chunk_html_keeps_opening_and_closing_pre_tags_balanced():
    text = "<pre>" + "\n".join(["metric: " + "x" * 90 for _ in range(80)]) + "</pre>"
    parts = list(chunk_html(text, 300))
    assert len(parts) > 1
    assert all(part.count("<pre>") == part.count("</pre>") for part in parts)
    assert all(len(unescape(TAG_RE.sub("", part)).encode("utf-16-le")) // 2 <= 300 for part in parts)


def test_decimal_units_and_docker_size_suffixes():
    assert size(1024**3) == "1.1 GB"
    assert size(1024**2) == "1.0 MB"
    assert size(10 * 1024**3) == "10.7 GB"
    assert converted_sizes("10MiB / 8GiB") == "10.5 MB / 8.6 GB"
    assert converted_sizes("0B / 0B") == "0B / 0B"


def test_log_check_html_is_styled_and_escapes_values():
    result = {
        "complete": True,
        "files": [
            {"component": "api", "name": "app.log", "bytes": 1234, "records": 1},
        ],
        "errors": [],
        "bytes_read": 1234,
        "total": 1,
        "levels": {"ERROR": 1},
        "unique": [
            {
                "level": "ERROR",
                "component": "api",
                "event_code": "010306",
                "event_name": "<script>alert(1)</script>",
                "message": "<b>Operation failed</b>",
                "traceback": "Traceback: <img src=x onerror=alert(1)>",
                "exception": "ValueError",
                "error_type": "HTTPException",
                "error_code": "E1",
                "error_msg": "<i>HTTP request processing failed</i>",
                "http_status": "422",
                "cause_types": "",
                "count": 2,
                "first_ts": 1_790_000_000,
                "last_ts": 1_790_000_001,
            }
        ],
    }
    text = log_check_html({"title": "o3go_stat"}, result)
    assert text.startswith("<!doctype html>")
    assert '<html lang="ru" data-theme="dark">' in text
    assert "<style>" in text
    assert "<details" in text
    assert "<script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "&lt;b&gt;Operation failed&lt;/b&gt;" in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert "<i>HTTP request processing failed</i>" not in text
    assert "<dt>extra.error.msg</dt><dd>&lt;i&gt;HTTP request processing failed&lt;/i&gt;</dd>" in text
    assert "Уникальных типов" in text


def test_degraded_report_explains_failed_probe_and_slow_answers(report):
    service = report["services"]["o3go"]
    service["status"] = "DEGRADED"
    service["http"]["web"].update(
        ok=False, last_ok=False, status_code=404, error="http_404", latency_ms=1002.3
    )
    service["http"]["api"]["latency_ms"] = 1100.0
    text = visible("\n".join(report_messages(report, target="o3go")))
    assert "Все сервисы работают с замечаниями." in text
    assert "o3go_stat: DEGRADED — есть замечания" in text
    assert "Не проходит: web — HTTP 404." in text
    assert "Время ответа выше порога 1000 мс: api." in text


def test_host_threshold_warning_is_explained(report):
    host = report["hosts"]["stat"]
    host["metrics"]["disks"].update(
        total=1000 * 1000**3,
        available=90 * 1000**3,
        used=910 * 1000**3,
        used_pct=91.0,
    )
    host["metrics"]["disks"]["filesystems"] = [
        {
            "source": "/dev/test",
            "total": 1000 * 1000**3,
            "available": 90 * 1000**3,
            "used": 910 * 1000**3,
            "free_pct": 9.0,
            "inode_free_pct": 99.0,
        }
    ]
    text = visible(host_text(host))
    assert "статус: WARN — предупреждение" in text
    assert "/dev/test" in text
    assert "ниже порога" in text


def test_local_diagnostics_are_collected_for_healthy_services(report):
    assert report["services"]["o3go"]["diagnostics"]
    text = visible("\n".join(report_messages(report, target="o3go")))
    assert text.count("локально: HTTP 503") == 2
