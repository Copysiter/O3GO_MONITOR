from __future__ import annotations

import re
import textwrap
import time
from collections import Counter
from datetime import datetime
from functools import lru_cache
from html import escape, unescape
from pathlib import Path
from zoneinfo import ZoneInfo

from .config import Thresholds

ICONS = {"OK": "🟢", "DEGRADED": "🟠", "DOWN": "🔴", "UNKNOWN": "⚪", "RECOVERING": "🔵"}
STATUS_LABELS = {
    "OK": "в норме",
    "DEGRADED": "есть замечания",
    "DOWN": "недоступен",
    "UNKNOWN": "нет данных",
    "RECOVERING": "восстанавливается",
}
HOST_LABELS = {"OK": "норма", "WARN": "предупреждение", "CRITICAL": "критично", "UNKNOWN": "нет данных"}
ERROR_LABELS = {
    "timeout": "таймаут",
    "connection_dns_or_tls": "ошибка подключения, DNS или TLS",
    "http_transport": "ошибка HTTP-транспорта",
    "unexpected_response": "ответ не соответствует ожидаемому",
    "response_too_large": "слишком большой ответ",
}
CATEGORY_LABELS = {
    "availability": "доступность",
    "latency": "медленные ответы",
    "unstable": "нестабильные ответы",
    "log_collection": "чтение логов",
    "ssh": "SSH-доступ",
    "metrics": "сбор метрик",
    "CPU": "загрузка процессора",
    "RAM": "занятая память",
    "load5/CPU": "очередь задач",
    "disk": "мало свободного места",
    "disk_collection": "неполная сводка дисков",
    "collection": "ошибка сбора",
}
SEVERITY_LABELS = {1: "предупреждение", 2: "критично"}

# A code block must not create horizontal scrolling on a phone.
CODE_WIDTH = 46
_DEFAULT_THRESHOLDS = Thresholds()
_TAG_RE = re.compile(r"<[^>]+>")
_HTML_TOKEN_RE = re.compile(r"&[^;\s]+;|<[^>]+>|.", re.S)
_BINARY_SIZE_RE = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)\s*(KiB|MiB|GiB|TiB)\b")
_BINARY_UNITS = {"KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}


def _utf16_length(value):
    return sum(2 if ord(character) > 0xFFFF else 1 for character in value)


def size(value):
    """Decimal units: 1 GB = 1000 MB, 1 MB = 1000 KB."""
    if value is None:
        return "неизвестно"
    if value >= 1000**3:
        return f"{value / 1000**3:.1f} GB"
    if value >= 1000**2:
        return f"{value / 1000**2:.1f} MB"
    if value >= 1000:
        return f"{value / 1000:.0f} KB"
    return f"{value:.0f} B"


def converted_sizes(value):
    """Convert Docker's binary MiB/GiB suffixes to decimal MB/GB."""
    text = str(value)

    def replace(match):
        amount = float(match.group(1)) * _BINARY_UNITS[match.group(2)]
        return size(amount)

    return _BINARY_SIZE_RE.sub(replace, text).replace("kB", "KB")


def stamp(value, tz="Europe/Moscow"):
    if not value:
        return "неизвестно"
    return datetime.fromtimestamp(value, ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S %Z")


def duration(seconds):
    seconds = max(0, int(seconds))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    return (f"{days} д " if days else "") + f"{hours} ч {minutes} мин"


def _plain(value):
    return escape(str(value), quote=False)


def _wrap_code_line(line):
    if not line or len(line) <= CODE_WIDTH:
        return [line]
    indent_length = len(line) - len(line.lstrip(" "))
    indent = line[:indent_length]
    content = line[indent_length:]
    width = max(8, CODE_WIDTH - indent_length)
    wrapped = textwrap.wrap(
        content,
        width=width,
        subsequent_indent="  ",
        break_long_words=True,
        break_on_hyphens=False,
        replace_whitespace=False,
        drop_whitespace=True,
    )
    return [indent + part for part in (wrapped or [""])]


def _pre(lines):
    wrapped = []
    for line in lines:
        wrapped.extend(_wrap_code_line(str(line)))
    return "<pre>" + escape("\n".join(wrapped), quote=False) + "</pre>"


def detailed_block(description, lines=()):
    """Plain Telegram text plus a short monospace block."""
    parts = []
    if description:
        parts.append(_plain(description))
    if lines:
        parts.append(_pre(lines))
    return "\n\n".join(parts)


def _thresholds(host):
    raw = host.get("thresholds")
    if isinstance(raw, Thresholds):
        return raw
    if isinstance(raw, dict):
        try:
            return Thresholds.model_validate(raw)
        except ValueError:
            pass
    return _DEFAULT_THRESHOLDS


def _host_findings(host):
    """Return a visual host level and plain-language findings for a host snapshot."""
    if not host.get("ok"):
        return "UNKNOWN", list(host.get("errors") or ["SSH-сбор не завершён"])
    metrics = host.get("metrics")
    if not metrics:
        return "UNKNOWN", list(host.get("errors") or ["метрики недоступны"])
    thresholds = _thresholds(host)
    findings = []
    critical = False

    def add(level, text):
        nonlocal critical
        critical = critical or level >= 2
        findings.append(text)

    cpu = metrics["cpu"]
    used = cpu.get("used_pct", 0)
    if used >= thresholds.cpu_critical_pct:
        add(2, f"CPU {used:.1f}% — выше критического порога {thresholds.cpu_critical_pct:g}%")
    elif used >= thresholds.cpu_warn_pct:
        add(1, f"CPU {used:.1f}% — выше порога {thresholds.cpu_warn_pct:g}%")

    memory = metrics["memory"]
    used = memory.get("used_pct", 0)
    if used >= thresholds.ram_critical_pct:
        add(2, f"RAM {used:.1f}% — выше критического порога {thresholds.ram_critical_pct:g}%")
    elif used >= thresholds.ram_warn_pct:
        add(1, f"RAM {used:.1f}% — выше порога {thresholds.ram_warn_pct:g}%")

    cpu_count = cpu.get("count") or 0
    load = metrics.get("load") or [0, 0, 0]
    load_ratio = load[1] / cpu_count if cpu_count else 0
    if load_ratio >= thresholds.load5_per_cpu_critical:
        add(
            2,
            f"load5/vCPU {load_ratio:.2f} — выше критического порога {thresholds.load5_per_cpu_critical:g}",
        )
    elif load_ratio >= thresholds.load5_per_cpu_warn:
        add(1, f"load5/vCPU {load_ratio:.2f} — выше порога {thresholds.load5_per_cpu_warn:g}")

    disks = metrics.get("disks") or {}
    if disks.get("complete") is False:
        add(1, "дисковая сводка неполная")
    total = disks.get("total") or 0
    available = disks.get("available") or 0
    if total:
        free_pct = 100 * available / total
        free_gb = available / 1000**3
        if free_pct < thresholds.disk_free_critical_pct or free_gb < thresholds.disk_free_critical_gb:
            add(
                2,
                f"свободно {free_pct:.1f}% диска ({size(available)}) — "
                f"ниже критического порога {thresholds.disk_free_critical_pct:g}%",
            )
        elif free_pct < thresholds.disk_free_warn_pct or free_gb < thresholds.disk_free_warn_gb:
            add(
                1,
                f"свободно {free_pct:.1f}% диска ({size(available)}) — "
                f"ниже порога {thresholds.disk_free_warn_pct:g}%",
            )
    for filesystem in disks.get("filesystems") or []:
        source = filesystem.get("source") or "?"
        free_pct = filesystem.get("free_pct")
        if free_pct is not None:
            if free_pct < thresholds.disk_free_critical_pct:
                add(2, f"{source}: свободно {free_pct:.2f}% — ниже критического порога")
            elif free_pct < thresholds.disk_free_warn_pct:
                add(1, f"{source}: свободно {free_pct:.2f}% — ниже порога")
        inode = filesystem.get("inode_free_pct")
        if inode is not None:
            if inode < thresholds.inode_free_critical_pct:
                add(2, f"{source}: свободно inode {inode:.2f}% — ниже критического порога")
            elif inode < thresholds.inode_free_warn_pct:
                add(1, f"{source}: свободно inode {inode:.2f}% — ниже порога")
    for error in host.get("errors") or []:
        add(1, f"ошибка сбора: {error}")

    level = "CRITICAL" if critical else "WARN" if findings else "OK"
    return level, findings


def _host_code_lines(host, metrics, thresholds, level):
    cpu = metrics["cpu"]
    memory = metrics["memory"]
    disks = metrics.get("disks") or {}
    load = metrics.get("load") or [0, 0, 0]
    cpu_count = cpu.get("count") or 0
    load_ratio = load[1] / cpu_count if cpu_count else 0
    swap_total = memory.get("swap_total") or 0
    swap_used = memory.get("swap_used") or 0
    swap_pct = 100 * swap_used / swap_total if swap_total else 0
    total = disks.get("total") or 0
    available = disks.get("available") or 0
    used = disks.get("used") or 0
    free_pct = 100 * available / total if total else 0

    lines = [
        f"статус: {level} — {HOST_LABELS.get(level, level)}",
        "",
        "Процессор (CPU)",
        f"  загрузка: {cpu.get('used_pct', 0):.2f}%",
        f"  виртуальных ядер (vCPU): {cpu_count}",
        f"  ожидание диска (iowait): {cpu.get('iowait_pct', 0):.2f}%",
        f"  отнято гипервизором (steal): {cpu.get('steal_pct', 0):.2f}%",
        f"  loadavg 1/5/15: {load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}",
        f"  нагрузка на ядро (load5/vCPU): {load_ratio:.3f}",
        f"  пороги CPU: {thresholds.cpu_warn_pct:g}% / {thresholds.cpu_critical_pct:g}%",
        f"  пороги очереди: {thresholds.load5_per_cpu_warn:g} / {thresholds.load5_per_cpu_critical:g}",
        "",
        "Оперативная память (RAM)",
        f"  занято: {size(memory.get('used'))} / {size(memory.get('total'))} "
        f"({memory.get('used_pct', 0):.2f}%)",
        f"  доступно: {size(memory.get('available'))}",
        f"  подкачка (swap): {size(swap_used)} / {size(swap_total)} ({swap_pct:.1f}%)",
        f"  пороги RAM: {thresholds.ram_warn_pct:g}% / {thresholds.ram_critical_pct:g}%",
        "",
        "Диск",
        f"  всего: {size(total)}",
        f"  занято: {size(used)} ({disks.get('used_pct', 0):.1f}%)",
        f"  Свободно: {size(available)} ({free_pct:.1f}%)",
        f"  порог предупреждения: свободно < {thresholds.disk_free_warn_pct:g}%",
        f"  критический порог: свободно < {thresholds.disk_free_critical_pct:g}%",
        f"  абсолютные пороги: {thresholds.disk_free_warn_gb:g} GB / {thresholds.disk_free_critical_gb:g} GB",
        f"  пороги inode: {thresholds.inode_free_warn_pct:g}% / {thresholds.inode_free_critical_pct:g}%",
    ]
    filesystems = disks.get("filesystems") or []
    if filesystems:
        lines.append("")
        for filesystem in filesystems:
            source = filesystem.get("source") or "?"
            free_pct_fs = filesystem.get("free_pct")
            inode = filesystem.get("inode_free_pct")
            lines.append(f"  {source}")
            if free_pct_fs is not None:
                lines.append(f"    свободно: {free_pct_fs:.2f}%")
            if inode is not None:
                lines.append(f"    свободно inode: {inode:.2f}%")
    return lines


def host_text(host, timezone="Europe/Moscow"):
    metrics = host.get("metrics")
    header = f"🖥 {host.get('title', host['id'])}\nСнимок: {stamp(host.get('ts'), timezone)}"
    if metrics:
        header += f"\nВремя работы: {duration(metrics.get('uptime', 0))}"
    parts = [_plain(header)]
    if not host.get("ok") or not metrics:
        details = host.get("errors") or ["метрики неизвестны"]
        parts.append(_plain("⚪ Метрики CPU/RAM/диски недоступны: " + "; ".join(details)))
        return "\n\n".join(parts)

    level, findings = _host_findings(host)
    if findings:
        parts.append(_plain("Требует внимания: " + "; ".join(findings) + "."))
    else:
        parts.append(_plain("CPU, память, очередь задач и диски в пределах порогов."))
    parts.append(_pre(_host_code_lines(host, metrics, _thresholds(host), level)))
    if not (metrics.get("disks") or {}).get("complete", True):
        errors = (metrics.get("disks") or {}).get("errors") or []
        if errors:
            parts.append(_plain("Ошибки чтения дисков: " + "; ".join(errors[:3])))
    return "\n\n".join(parts)


def _short_status_reason(service):
    status = service.get("status")
    if status == "OK":
        return "норма"
    if status == "UNKNOWN":
        return "нет данных обязательных HTTP-проверок"
    if status == "RECOVERING":
        return "идёт подтверждение восстановления"
    http = service.get("http") or {}
    failed = [
        (name, result)
        for name, result in http.items()
        if result.get("enabled", True) and result.get("required", True) and not result.get("ok")
    ]
    if failed:
        descriptions = []
        for name, result in failed:
            if result.get("status_code") is not None:
                descriptions.append(f"{name} — HTTP {result['status_code']}")
            elif result.get("error"):
                descriptions.append(f"{name} — {ERROR_LABELS.get(result['error'], result['error'])}")
            else:
                descriptions.append(name)
        return "не проходит " + ", ".join(descriptions)
    if not service.get("container_known"):
        return "состояние контейнеров неизвестно"
    problems = service.get("problems") or []
    if problems:
        return "проблемы контейнеров: " + "; ".join(problems[:3])
    return STATUS_LABELS.get(status, str(status))


def _service_summary_sentence(service, slow_ms, timezone="Europe/Moscow"):
    status = service.get("status")
    diagnostics = service.get("diagnostics") or {}
    http = service.get("http") or {}
    sentences = []
    if service.get("maintenance"):
        sentences.append(f"Обслуживание до {stamp(service['maintenance'], timezone)}.")
    if status == "UNKNOWN":
        sentences.append("Нет данных обязательных HTTP-проверок.")
    elif status == "RECOVERING":
        sentences.append(
            "Идёт подтверждение восстановления: последние попытки успешны, но нужного числа успешных проверок ещё нет."
        )
    failed = [
        (name, result)
        for name, result in http.items()
        if result.get("enabled", True) and result.get("required", True) and not result.get("ok")
    ]
    if failed:
        descriptions = []
        for name, result in failed:
            if result.get("status_code") is not None:
                descriptions.append(f"{name} — HTTP {result['status_code']}")
            elif result.get("error"):
                descriptions.append(f"{name} — {ERROR_LABELS.get(result['error'], result['error'])}")
            else:
                descriptions.append(name)
        sentences.append("Не проходит: " + ", ".join(descriptions) + ".")
        for name, _result in failed:
            local = diagnostics.get(f"local_{name}_url")
            if isinstance(local, dict) and local.get("status_code") == 200:
                sentences.append(f"Локальная проверка {name} на сервере проходит: HTTP 200.")
    elif status in {"OK", "DEGRADED"}:
        sentences.append("Обязательные HTTP-проверки проходят.")
    slow_names = [
        name
        for name, result in http.items()
        if result.get("enabled", True)
        and result.get("ok")
        and result.get("latency_ms") is not None
        and result["latency_ms"] > slow_ms
    ]
    if slow_names:
        sentences.append("Время ответа выше порога " + f"{slow_ms:g} мс: " + ", ".join(slow_names) + ".")
    if service.get("container_known"):
        sentences.append(
            f"Контейнеры: {service.get('healthy_count', 0)} из {service.get('expected_count', 0)} "
            "проходят проверку состояния Docker (healthy)."
        )
    else:
        sentences.append("Состояние контейнеров неизвестно.")
    problems = service.get("problems") or []
    if problems:
        sentences.append("Проблемы: " + "; ".join(problems[:5]) + ".")
    return " ".join(sentences)


def _probe_code_lines(service, slow_ms):
    http = service.get("http") or {}
    diagnostics = service.get("diagnostics") or {}
    lines = [f"HTTP-проверки (порог {slow_ms:g} мс)"]
    if not http:
        lines.append("  нет данных")
        return lines
    used_local = set()
    for name, result in http.items():
        display = name
        if not result.get("enabled", True):
            lines.append(f"  {display}: проверка отключена")
        else:
            code = result.get("status_code")
            status_text = f"HTTP {code}" if code is not None else "HTTP —"
            latency = result.get("latency_ms")
            latency_text = f"{latency:.1f} мс" if latency is not None else "—"
            attempts = result.get("attempts") or []
            lines.append(f"  {display}")
            lines.append(f"    снаружи: {status_text}, {latency_text}, попыток {len(attempts)}")
            if result.get("ok") and latency is not None and latency > slow_ms:
                lines.append("    медленнее порога")
            if not result.get("ok"):
                error = result.get("error")
                if error:
                    reason = ERROR_LABELS.get(error)
                    lines.append("    ошибка: " + str(error) + (f" — {reason}" if reason else ""))
            checks = result.get("checks") or {}
            if checks:
                checks_text = ", ".join(
                    f"{key} — {'ок' if value == 'ok' else 'ошибка'}" for key, value in checks.items()
                )
                lines.append(f"    зависимости {name}: {checks_text}")
            if result.get("transient"):
                lines.append("    временный сбой: был, повтор успешен")
        diagnostic = diagnostics.get(f"local_{name}_url")
        if isinstance(diagnostic, dict):
            used_local.add(name)
            local_code = diagnostic.get("status_code")
            local_latency = diagnostic.get("latency_ms")
            if local_code is not None:
                latency_text = f", {local_latency:.1f} мс" if local_latency is not None else ""
                lines.append(f"    локально: HTTP {local_code}{latency_text}")
            elif diagnostic.get("error"):
                lines.append(f"    локально: {diagnostic['error']}")
    local_lines = []
    for key, diagnostic in diagnostics.items():
        if not isinstance(diagnostic, dict):
            continue
        match = re.fullmatch(r"local_(.+)_url", key)
        if not match:
            continue
        name = match.group(1)
        if name in used_local:
            continue
        code = diagnostic.get("status_code")
        latency = diagnostic.get("latency_ms")
        if code is not None:
            latency_text = f", {latency:.1f} мс" if latency is not None else ""
            local_lines.append(f"  локально {name}: HTTP {code}{latency_text}")
        elif diagnostic.get("error"):
            local_lines.append(f"  локально {name}: {diagnostic['error']}")
    if local_lines:
        lines.append("")
        lines.extend(local_lines)
    return lines


def _container_code_lines(container):
    name = container.get("service") or "контейнер"
    state = container.get("status") or "—"
    health = container.get("health") or "—"
    lines = [f"{name}: {state} / {health}"]
    if container.get("started_at"):
        lines.append(f"  запущен: {container['started_at']}")
    lines.append(f"  перезапусков (restart_count): {container.get('restart_count', '—')}")
    lines.append(f"  убит из-за памяти (OOMKilled): {'да' if container.get('oom_killed') else 'нет'}")
    stats = container.get("stats") or {}
    if stats:
        lines.append(f"  CPU: {stats.get('CPUPerc', '—')}")
        lines.append(f"  RAM: {converted_sizes(stats.get('MemUsage', '—'))}")
        lines.append(f"  PIDs: {stats.get('PIDs', '—')}")
        lines.append(f"  сеть RX/TX: {converted_sizes(stats.get('NetIO', '—'))}")
        lines.append(f"  диск R/W: {converted_sizes(stats.get('BlockIO', '—'))}")
    return lines


def service_text(service, timezone="Europe/Moscow", containers=False, slow_ms=1000):
    status = service.get("status", "UNKNOWN")
    title = service.get("title", service.get("id", "сервис"))
    host_title = service.get("host_title", service.get("host", "—"))
    header = (
        f"{ICONS.get(status, '⚪')} {title}\n"
        f"Статус: {STATUS_LABELS.get(status, status)} ({status})\n"
        f"Сервер: {host_title}\n"
        f"Сервис: {title}"
    )
    parts = [_plain(header)]
    summary = _service_summary_sentence(service, slow_ms, timezone)
    if summary:
        parts.append(_plain(summary))
    parts.append(_pre(_probe_code_lines(service, slow_ms)))

    container_known = service.get("container_known")
    containers_list = service.get("containers") or []
    container_lines = ["Контейнеры (Docker)"]
    if container_known:
        container_lines.append(
            f"  обязательные healthy: {service.get('healthy_count', 0)} из {service.get('expected_count', 0)}"
        )
        restart_total = sum(
            item.get("restart_count") or 0
            for item in containers_list
            if isinstance(item.get("restart_count"), int)
        )
        oom = any(bool(item.get("oom_killed")) for item in containers_list)
        container_lines.append(f"  перезапусков (всего): {restart_total}")
        container_lines.append(f"  OOMKilled: {'да' if oom else 'нет'}")
    else:
        container_lines.append("  нет данных")
    parts.append(_pre(container_lines))

    if containers and containers_list:
        parts.append(_plain("Детали контейнеров:"))
        for container in containers_list:
            parts.append(_pre(_container_code_lines(container)))
    return "\n\n".join(parts)


@lru_cache(maxsize=1)
def _html_css():
    assets = Path(__file__).with_name("assets")
    return (
        (assets / "onest-fonts.css").read_text(encoding="utf-8")
        + "\n"
        + (assets / "report.css").read_text(encoding="utf-8")
    )


_UI_ICONS = {
    "o3go_monitor": "M3 13h4l2.4-6 5.2 13 2.5-7H21",
    "list": "M3.5 5.5h.2M3.5 12h.2m-.2 6.5h.2M8 5.5h13M8 12h13M8 18.5h13",
    "files": "M12 2 3 7v10l9 5 9-5V7ZM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5",
    "drive": "M2.5 13.5h19m-19 0 3.1-8a2 2 0 0 1 1.9-1.3h9a2 2 0 0 1 1.9 1.3l3.1 8m-19 0v4.3a2 2 0 0 0 2 2h15a2 2 0 0 0 2-2v-4.3M6 16.7h.1m3.6 0h.1",
    "cpu": "M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2ZM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3",
    "ram": "M3.3 5.5h17.4A1.3 1.3 0 0 1 22 6.8V15a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V6.8a1.3 1.3 0 0 1 1.3-1.3ZM5 16v2.5M8.5 16v2.5M12 16v2.5m3.5-2.5v2.5M19 16v2.5M6 9v3m4-3v3m4-3v3m4-3v3",
    "network": "M3 8l4.5-4.5L12 8M7.5 4v15M12 16l4.5 4.5L21 16m-4.5 4V5",
    "clock": "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM12 6v6l4 2",
    "alert": "M12 3 2.5 20h19ZM12 9v4m0 3.5h.01",
    "server": "M4 3.5h16a1.5 1.5 0 0 1 1.5 1.5v10a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 15V5A1.5 1.5 0 0 1 4 3.5Zm4 17h8m-4-4v4",
    "check": "m4 12 5 5L20 6",
    "history": "M3 11a9 9 0 1 1 2.6 7.4M3 4.5V11h6M12 7v5l3.3 2",
}
_BRAND_SVG = (
    '<svg class="brand-mark" viewBox="0 0 36 36" aria-hidden="true">'
    '<rect x="1" y="1" width="34" height="34" rx="10" fill="#2c3953"/>'
    '<path d="M6.5 18.5h4.8l2.5-6.7 5.2 14 2.7-7.3h6.2" fill="none" stroke="#92b5ff" '
    'stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def _icon(name):
    path = _UI_ICONS.get(name, _UI_ICONS["o3go_monitor"])
    return f'<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="{path}"/></svg>'


def _html_page(title, top_label, nav, body):
    links = "".join(f'<a href="#{href}">{escape(label)}</a>' for href, label in nav)
    return (
        "\n".join(
            [
                "<!doctype html>",
                '<html lang="ru" data-theme="dark">',
                "<head>",
                '<meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">',
                '<meta name="color-scheme" content="dark">',
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                "style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'\">",
                f"<title>{escape(title)}</title>",
                f"<style>{_html_css()}</style>",
                "</head>",
                "<body>",
                '<header class="top"><div class="wrap top-inner">',
                f'<div class="brand">{_BRAND_SVG}O3GO Monitor</div>',
                f'<nav class="nav" aria-label="Разделы отчёта">{links}</nav>',
                f'<div class="top-end"><span class="top-chip">{escape(top_label)}</span></div>',
                "</div></header>",
                '<main class="wrap" id="top">',
                body,
                '<footer class="footer"><span><span class="dot"></span>O3GO Monitor · данные на момент проверки</span>'
                "<span>Отчёт сформирован автоматически</span></footer>",
                "</main>",
                "</body>",
                "</html>",
            ]
        )
        + "\n"
    )


def _log_event_html(event, index, timezone):
    level = str(event.get("level") or "—").upper()
    level_class = {
        "WARNING": "warning",
        "ERROR": "error",
        "CRITICAL": "critical",
        "FATAL": "fatal",
    }.get(level, "other")
    component = str(event.get("component") or "—")
    event_code = str(event.get("event_code") or "").strip()
    event_name = str(event.get("event_name") or "").strip()
    message = str(event.get("message") or "").strip()
    traceback = str(event.get("traceback") or "").strip()
    title = " · ".join(part for part in (component, event_code) if part)
    subtitle = event_name or message
    if len(subtitle) > 160:
        subtitle = subtitle[:157] + "…"
    count = int(event.get("count") or 0)
    fields = []
    for label, field in (
        ("Код события", "event_code"),
        ("Имя события", "event_name"),
        ("extra.error.type", "error_type"),
        ("extra.error.code", "error_code"),
        ("extra.error.msg", "error_msg"),
        ("extra.error.http_status", "http_status"),
        ("extra.error.cause_types", "cause_types"),
        ("Исключение", "exception"),
    ):
        value = str(event.get(field) or "").strip()
        if value:
            fields.append(f'<div class="field"><dt>{escape(label)}</dt><dd>{escape(value)}</dd></div>')
    fields_html = '<dl class="fields">' + "".join(fields) + "</dl>" if fields else ""
    open_attr = " open" if index == 1 else ""
    return f"""<details class="event event-{level_class}"{open_attr}>
<summary>
<span class="badge">{escape(level)}</span>
<span class="summary-main">
<span class="summary-title">{escape(title)}</span>
<span class="summary-sub">{escape(subtitle)}</span>
</span>
<span class="summary-count">× {count:,}</span>
</summary>
<div class="event-body">
{fields_html}
<div class="timeline"><span>Первое: {escape(stamp(event.get("first_ts"), timezone))}</span><span>Последнее: {escape(stamp(event.get("last_ts"), timezone))}</span><span>Повторов: {count:,}</span></div>
{f"<h3>Сообщение</h3><pre>{escape(message)}</pre>" if message else ""}
{f"<h3>Traceback</h3><pre>{escape(traceback)}</pre>" if traceback else ""}
</div>
</details>"""


def _stat(label, value, icon, *, small=False, detail=""):
    cls = "stat-value small" if small else "stat-value"
    sub = f'<div class="stat-sub">{escape(detail)}</div>' if detail else ""
    return (
        '<div class="stat"><div class="stat-label">'
        f"{_icon(icon)}{escape(label)}</div>"
        f'<div class="{cls}">{escape(str(value))}</div>{sub}</div>'
    )


def log_check_html(service, result, timezone="Europe/Moscow", generated=None):
    """Self-contained dark HTML report with unique error-like events."""
    title = (
        service.get("title", service.get("id", "сервис"))
        if isinstance(service, dict)
        else getattr(service, "title", getattr(service, "id", "сервис"))
    )
    generated = time.time() if generated is None else generated
    if result.get("disabled"):
        body = (
            '<div class="titlebar"><div><div class="eyebrow">Диагностика</div>'
            "<h1>Проверка логов</h1></div></div>"
            '<section class="panel">Проверка логов отключена в настройках.</section>'
        )
        return _html_page("Проверка логов — отключено", "Логи отключены", [], body)

    unique = result.get("unique") or []
    files = result.get("files") or []
    errors = result.get("errors") or []
    levels = result.get("levels") or {}
    total = int(result.get("total") or 0)
    state = "warn" if errors else "ok"
    state_text = "есть ошибки чтения" if errors else "готово"
    titlebar = (
        '<div class="titlebar"><div><div class="eyebrow">Диагностика</div>'
        "<h1>Проверка логов</h1>"
        f'<div class="title-sub"><span>{escape(title)}</span>'
        f"<span>{escape(stamp(generated, timezone))}</span></div></div>"
        f'<div class="title-actions"><span class="status {state}">{state_text}</span></div></div>'
    )
    stats = "".join(
        [
            _stat("Записей", f"{total:,}", "list"),
            _stat("Уникальных типов", f"{len(unique):,}", "o3go_monitor"),
            _stat("Прочитано", size(int(result.get("bytes_read") or 0)), "drive"),
            _stat("Файлов", f"{len(files):,}", "files"),
        ]
    )
    parts = [titlebar, f'<section class="stats" aria-label="Сводка">{stats}</section>']
    parts.append('<section class="section" id="files">')
    parts.append(
        f'<div class="section-head"><h2>Источник</h2><span class="section-count">{len(files)}</span></div>'
    )
    parts.append(
        '<div class="panel"><p class="hint">Только активные файлы без даты в имени. '
        "Архивы и .gz не читаются.</p>"
    )
    if files:
        parts.append('<ul class="files">')
        for file in files:
            parts.append(
                "<li>"
                f"<strong>{escape(file.get('component', '—'))}</strong>"
                f"<code>{escape(file.get('name', '—'))}</code>"
                f"<small>{escape(size(int(file.get('bytes') or 0)))} · "
                f"записей {int(file.get('records') or 0):,}</small>"
                "</li>"
            )
        parts.append("</ul>")
    else:
        parts.append('<p class="hint">Файлы не прочитаны.</p>')
    if levels:
        parts.append('<div class="level-strip">')
        for level in ("WARNING", "ERROR", "CRITICAL", "FATAL"):
            if levels.get(level):
                parts.append(
                    f'<span class="level-chip {level.lower()}">{escape(level)} · '
                    f"{int(levels[level]):,}</span>"
                )
        parts.append("</div>")
    parts.append("</div></section>")
    if errors:
        parts.append('<div class="banner warn"><strong>Ошибки чтения:</strong> ')
        parts.append("; ".join(escape(str(error)) for error in errors))
        parts.append("</div>")
    parts.append('<section class="section" id="types">')
    parts.append(
        '<div class="section-head"><h2>Уникальные типы</h2>'
        f'<span class="section-count">{len(unique)}</span></div>'
    )
    if not unique:
        parts.append(
            '<div class="empty">Событий WARNING / ERROR / CRITICAL / FATAL '
            "в активных файлах не найдено.</div>"
        )
    else:
        parts.append('<div class="event-grid">')
        parts.extend(_log_event_html(event, index, timezone) for index, event in enumerate(unique, 1))
        parts.append("</div>")
    parts.append("</section>")
    return _html_page(
        f"Проверка логов — {title}",
        "Проверка логов",
        [("top", "Сводка"), ("files", "Файлы"), ("types", "Типы")],
        "\n".join(parts),
    )


def latency_detail(service, slow_ms):
    http = service.get("http") or {}
    slow = [
        (name, result)
        for name, result in http.items()
        if result.get("enabled", True)
        and result.get("ok")
        and result.get("latency_ms") is not None
        and result["latency_ms"] > slow_ms
    ]
    names = ", ".join(name for name, _result in slow)
    description = f"Время ответа выше порога {slow_ms:g} мс" + (f": {names}." if names else ".")
    lines = [f"порог медленного ответа: {slow_ms:g} мс"]
    for name, result in slow:
        code = result.get("status_code")
        latency = result.get("latency_ms")
        lines.append(
            f"{name}: {latency:.1f} мс" if latency is not None else f"{name}: время ответа неизвестно"
        )
        if code is not None:
            lines.append(f"  HTTP: {code}")
    lines.append(
        f"контейнеры healthy: {service.get('healthy_count', 0)} из {service.get('expected_count', 0)}"
    )
    return detailed_block(description, lines)


def unstable_detail(service):
    http = service.get("http") or {}
    lines = []
    for name, result in http.items():
        if not result.get("enabled", True):
            continue
        attempts = result.get("attempts") or []
        failures = sum(1 for attempt in attempts if not attempt.get("ok"))
        if result.get("transient") or failures:
            lines.append(f"{name}: сбоев {failures} из {len(attempts)} попыток")
    description = "Повторялись сбои HTTP-проверок с успешной повторной попыткой."
    if not lines:
        lines = ["данные о попытках отсутствуют"]
    return detailed_block(description, lines)


def _summary_paragraph(report, selected, host_ids, slow_ms):
    selected = list(selected)
    sentences = []
    if selected:
        counts = Counter(service.get("status") for service in selected)
        total = len(selected)
        if counts.get("OK") == total:
            sentences.append("Все сервисы в норме.")
        elif counts.get("DEGRADED") == total:
            sentences.append("Все сервисы работают с замечаниями.")
        elif counts.get("DOWN") == total:
            sentences.append("Все сервисы недоступны.")
        else:
            sentences.append(
                f"Сервисов в норме: {counts.get('OK', 0)} из {total}; "
                f"с замечаниями: {counts.get('DEGRADED', 0)}; "
                f"недоступных: {counts.get('DOWN', 0)}; "
                f"без данных: {counts.get('UNKNOWN', 0)}; "
                f"восстанавливается: {counts.get('RECOVERING', 0)}."
            )
        reasons = [
            f"{service.get('title', service['id'])}: {_short_status_reason(service)}"
            for service in selected
            if service.get("status") != "OK"
        ]
        if reasons:
            sentences.append("Причины: " + "; ".join(reasons) + ".")
        slow = []
        for service in selected:
            names = [
                name
                for name, result in (service.get("http") or {}).items()
                if result.get("enabled", True)
                and result.get("ok")
                and result.get("latency_ms") is not None
                and result["latency_ms"] > slow_ms
            ]
            if names:
                slow.append(f"{service.get('title', service['id'])} ({', '.join(names)})")
        if slow:
            sentences.append(f"Медленные HTTP-ответы (порог {slow_ms:g} мс): " + "; ".join(slow) + ".")
    for host_id, host in report.get("hosts", {}).items():
        if host_id not in host_ids:
            continue
        if not host:
            continue
        _level, findings = _host_findings(host)
        if findings:
            sentences.append(f"{host.get('title', host_id)}: " + "; ".join(findings[:6]) + ".")
    if report.get("errors"):
        sentences.append("Проверка неполная: " + "; ".join(report["errors"]) + ".")
    return " ".join(sentences)


def _summary_html(report, timezone, selected, host_ids, slow_ms, active_incidents=None):
    initiator = str(report.get("initiator", "")).replace(" · ", ", ")
    header = (
        f"📊 O3GO Monitor\n"
        f"Проверка #{report['id']}\n"
        f"{stamp(report['finished'], timezone)}\n"
        f"Инициатор: {initiator}\n"
        f"Длительность: {report.get('duration_seconds', 0):.1f} с"
    )
    parts = [_plain(header)]
    paragraph = _summary_paragraph(report, selected, host_ids, slow_ms)
    if paragraph:
        parts.append(_plain(paragraph))
    code_lines = []
    if active_incidents is not None:
        code_lines.append(f"открытых инцидентов: {active_incidents}")
    for service in selected:
        status = service.get("status", "UNKNOWN")
        code_lines.append(
            f"{service.get('title', service['id'])}: {status} — {STATUS_LABELS.get(status, status)}"
        )
    for host_id, host in report.get("hosts", {}).items():
        if host_id not in host_ids:
            continue
        if not host:
            continue
        level, _findings = _host_findings(host)
        code_lines.append(f"{host.get('title', host_id)}: {level} — {HOST_LABELS.get(level, level)}")
    code_lines.append(f"порог медленного ответа: {slow_ms:g} мс")
    parts.append(_pre(code_lines))
    return "\n\n".join(parts)


def _bar(percent, tone=""):
    try:
        value = max(0.0, min(100.0, float(percent)))
    except (TypeError, ValueError):
        value = 0.0
    return f'<div class="bar {tone}"><i style="width:{value:.1f}%"></i></div>'


def _host_metric_html(label, value, *, icon, detail, bar_percent, tone):
    return (
        '<div class="mini">'
        f'<div class="mini-label">{_icon(icon)}{escape(label)}</div>'
        f'<div class="mini-value">{escape(value)}</div>'
        f'<div class="mini-sub">{escape(detail)}</div>'
        f"{_bar(bar_percent, tone)}"
        "</div>"
    )


def _host_card_html(host, timezone):
    host_id = host.get("id", "server")
    title = host.get("title", host_id)
    level, findings = _host_findings(host)
    level_class = {
        "OK": "ok",
        "WARN": "host-warn",
        "CRITICAL": "host-critical",
        "UNKNOWN": "host-unknown",
    }.get(level, "unknown")
    metrics = host.get("metrics")
    header = (
        '<div class="card-head"><div>'
        '<div class="eyebrow">Сервер</div>'
        f'<h3 class="card-title">{escape(title)}</h3>'
        "</div>"
        f'<span class="status {level_class}">{escape(HOST_LABELS.get(level, level))}</span></div>'
    )
    meta = [escape(stamp(host.get("ts"), timezone))]
    if metrics:
        meta.append("Время работы: " + escape(duration(metrics.get("uptime", 0))))
    parts = [
        '<article class="card">',
        header,
        '<div class="card-sub">' + " · ".join(meta) + "</div>",
    ]
    if not host.get("ok") or not metrics:
        details = host.get("errors") or ["метрики неизвестны"]
        parts.append(
            '<div class="banner warn">Метрики CPU/RAM/диски недоступны: '
            + escape("; ".join(str(item) for item in details))
            + "</div>"
        )
        parts.append("</article>")
        return "".join(parts)

    if findings:
        parts.append('<ul class="findings">')
        row_class = "critical" if level == "CRITICAL" else ""
        for finding in findings:
            parts.append(f'<li class="{row_class}">{escape(finding)}</li>')
        parts.append("</ul>")
    else:
        parts.append('<p class="service-summary">CPU, память, очередь задач и диски в пределах порогов.</p>')

    thresholds = _thresholds(host)
    cpu = metrics.get("cpu") or {}
    memory = metrics.get("memory") or {}
    disks = metrics.get("disks") or {}
    load = metrics.get("load") or [0, 0, 0]
    cpu_count = cpu.get("count") or 0
    load_ratio = load[1] / cpu_count if cpu_count else 0
    used_cpu = float(cpu.get("used_pct", 0) or 0)
    used_ram = float(memory.get("used_pct", 0) or 0)
    total_disk = float(disks.get("total") or 0)
    free_disk = 100 * (disks.get("available") or 0) / total_disk if total_disk else 0
    free_disk_pct = float(free_disk)

    def tone(value, warn, critical):
        if value >= critical:
            return "critical"
        if value >= warn:
            return "warn"
        return "good"

    cpu_tone = tone(used_cpu, thresholds.cpu_warn_pct, thresholds.cpu_critical_pct)
    ram_tone = tone(used_ram, thresholds.ram_warn_pct, thresholds.ram_critical_pct)
    # Disk bars show free space, but the threshold is a lower bound.
    disk_tone = (
        "critical"
        if free_disk_pct < thresholds.disk_free_critical_pct
        else "warn"
        if free_disk_pct < thresholds.disk_free_warn_pct
        else "good"
    )
    load_tone = tone(
        load_ratio,
        thresholds.load5_per_cpu_warn,
        thresholds.load5_per_cpu_critical,
    )
    load_bar = (
        100 * load_ratio / thresholds.load5_per_cpu_critical if thresholds.load5_per_cpu_critical else 0
    )
    parts.append('<div class="host-metrics">')
    parts.append(
        _host_metric_html(
            "CPU",
            f"{used_cpu:.1f}%",
            icon="cpu",
            detail=f"{cpu_count} vCPU · iowait {cpu.get('iowait_pct', 0):.1f}%",
            bar_percent=used_cpu,
            tone=cpu_tone,
        )
    )
    parts.append(
        _host_metric_html(
            "RAM",
            f"{used_ram:.1f}%",
            icon="ram",
            detail=f"{size(memory.get('used'))} / {size(memory.get('total'))}",
            bar_percent=used_ram,
            tone=ram_tone,
        )
    )
    parts.append(
        _host_metric_html(
            "Диск · свободно",
            f"{free_disk_pct:.1f}%",
            icon="drive",
            detail=f"свободно {size(disks.get('available'))}",
            bar_percent=free_disk_pct,
            tone=disk_tone,
        )
    )
    parts.append(
        _host_metric_html(
            "Load5 / vCPU",
            f"{load_ratio:.2f}",
            icon="network",
            detail="loadavg " + " / ".join(f"{value:.2f}" for value in load[:3]),
            bar_percent=load_bar,
            tone=load_tone,
        )
    )
    parts.append("</div>")
    detail_lines = "\n".join(_host_code_lines(host, metrics, thresholds, level))
    parts.append(
        '<details class="more"><summary>Подробные метрики и пороги</summary>'
        f'<div class="more-body"><pre>{escape(detail_lines)}</pre></div></details>'
    )
    disk_errors = disks.get("errors") or []
    if disk_errors:
        parts.append(
            '<div class="banner warn">Ошибки чтения дисков: '
            + escape("; ".join(str(item) for item in disk_errors[:3]))
            + "</div>"
        )
    parts.append("</article>")
    return "".join(parts)


def _check_html(name, check, diagnostics, slow_ms):
    heading = f'<div class="check-name">{escape(name)}</div>'
    if not check.get("enabled", True):
        return (
            '<div class="check"><div class="check-head">'
            f"{heading}"
            '<span class="status disabled">отключена</span>'
            "</div></div>"
        )
    code = check.get("status_code")
    latency = check.get("latency_ms")
    ok = bool(check.get("ok"))
    status_class = "ok" if ok else "bad"
    http_text = f"HTTP {code}" if code is not None else "HTTP —"
    meta = [f"снаружи: {escape(http_text)}"]
    if latency is not None:
        meta.append(f"{float(latency):.1f} мс")
    meta.append(f"попыток: {len(check.get('attempts') or [])}")
    detail = []
    if ok and latency is not None and latency > slow_ms:
        detail.append('<span class="tag warn">медленнее порога</span>')
    if check.get("transient"):
        detail.append('<span class="tag warn">временный сбой, повтор успешен</span>')
    checks = check.get("checks") or {}
    for key, value in checks.items():
        tag_class = "ok" if value == "ok" else "bad"
        detail.append(
            f'<span class="tag {tag_class}">{escape(key)} · '
            f"{escape('ок' if value == 'ok' else str(value))}</span>"
        )
    local = diagnostics.get(f"local_{name}_url")
    if isinstance(local, dict):
        local_code = local.get("status_code")
        local_latency = local.get("latency_ms")
        if local_code is not None:
            text = f"локально: HTTP {local_code}"
            if local_latency is not None:
                text += f" · {float(local_latency):.1f} мс"
            detail.append(f'<span class="tag">{escape(text)}</span>')
        elif local.get("error"):
            detail.append(f'<span class="tag warn">локально: {escape(str(local["error"]))}</span>')
    parts = [
        '<div class="check">',
        f'<div class="check-head">{heading}<span class="status {status_class}">{escape(http_text)}</span></div>',
        f'<div class="check-meta">{"".join(f"<span>{item}</span>" for item in meta)}</div>',
    ]
    if detail:
        parts.append('<div class="check-detail">' + "".join(detail) + "</div>")
    if not ok and check.get("error"):
        error = str(check["error"])
        reason = ERROR_LABELS.get(error)
        parts.append(
            f'<div class="check-errors">{escape(error)}{f" — {escape(reason)}" if reason else ""}</div>'
        )
    parts.append("</div>")
    return "".join(parts)


def _container_html(container):
    service = container.get("service") or "контейнер"
    state = container.get("status") or "—"
    health = container.get("health") or "—"
    rows = [
        ("Запущен", container.get("started_at") or "—"),
        ("Перезапусков", str(container.get("restart_count", "—"))),
        ("OOMKilled", "да" if container.get("oom_killed") else "нет"),
    ]
    stats = container.get("stats") or {}
    if stats:
        rows.extend(
            [
                ("CPU", stats.get("CPUPerc", "—")),
                ("RAM", converted_sizes(stats.get("MemUsage", "—"))),
                ("PIDs", stats.get("PIDs", "—")),
                ("Сеть RX/TX", converted_sizes(stats.get("NetIO", "—"))),
                ("Диск R/W", converted_sizes(stats.get("BlockIO", "—"))),
            ]
        )
    body = "".join(f"<span><b>{escape(label)}</b>{escape(str(value))}</span>" for label, value in rows)
    return (
        '<details class="container">'
        f"<summary><strong>{escape(service)}</strong> <small>{escape(state)} / {escape(health)}</small></summary>"
        f'<div class="container-body">{body}</div></details>'
    )


def _service_card_html(service, timezone, slow_ms):
    status = service.get("status", "UNKNOWN")
    title = service.get("title", service.get("id", "сервис"))
    host_title = service.get("host_title", service.get("host", "—"))
    status_class = {
        "OK": "ok",
        "DEGRADED": "warn",
        "DOWN": "down",
        "UNKNOWN": "unknown",
        "RECOVERING": "recovering",
    }.get(status, "unknown")
    parts = [
        '<article class="card">',
        '<div class="card-head"><div>',
        f'<div class="eyebrow">{escape(host_title)}</div>',
        f'<h3 class="card-title">{escape(title)}</h3>',
        "</div>",
        f'<span class="status {status_class}">{escape(status)} · {escape(STATUS_LABELS.get(status, status))}</span>',
        "</div>",
    ]
    summary = _service_summary_sentence(service, slow_ms, timezone)
    if summary:
        parts.append(f'<p class="service-summary">{escape(summary)}</p>')
    http = service.get("http") or {}
    diagnostics = service.get("diagnostics") or {}
    if http:
        parts.append('<div class="http-list">')
        for name, check in http.items():
            parts.append(_check_html(name, check, diagnostics, slow_ms))
        parts.append("</div>")
    else:
        parts.append('<p class="service-summary">HTTP-проверок нет.</p>')
    extra_local = []
    for key, diagnostic in diagnostics.items():
        match = re.fullmatch(r"local_(.+)_url", key)
        if not match or match.group(1) in http or not isinstance(diagnostic, dict):
            continue
        code = diagnostic.get("status_code")
        latency = diagnostic.get("latency_ms")
        if code is not None:
            text = f"локально {match.group(1)}: HTTP {code}"
            if latency is not None:
                text += f" · {float(latency):.1f} мс"
            extra_local.append(f'<span class="tag">{escape(text)}</span>')
        elif diagnostic.get("error"):
            extra_local.append(
                f'<span class="tag warn">локально {escape(match.group(1))}: '
                f"{escape(str(diagnostic['error']))}</span>"
            )
    if extra_local:
        parts.append('<div class="check-detail">' + "".join(extra_local) + "</div>")

    containers = service.get("containers") or []
    if service.get("container_known"):
        healthy = service.get("healthy_count", 0)
        expected = service.get("expected_count", 0)
        container_class = "ok" if healthy == expected else "bad"
        restart_total = sum(
            item.get("restart_count") or 0
            for item in containers
            if isinstance(item.get("restart_count"), int)
        )
        oom = any(bool(item.get("oom_killed")) for item in containers)
        parts.append(
            '<div class="container-line">'
            f'<span class="status {container_class}">Контейнеры: {healthy} из {expected} healthy</span>'
            f"<span>перезапусков: {restart_total}</span>"
            f"<span>OOMKilled: {'да' if oom else 'нет'}</span>"
            "</div>"
        )
        if containers:
            parts.append(
                f'<details class="more"><summary>Контейнеры · {len(containers)}</summary>'
                '<div class="more-body"><div class="containers">'
                + "".join(_container_html(container) for container in containers)
                + "</div></div></details>"
            )
    else:
        parts.append(
            '<div class="container-line"><span class="status unknown">Состояние контейнеров неизвестно</span></div>'
        )
    parts.append("</article>")
    return "".join(parts)


def report_html(
    report,
    timezone="Europe/Moscow",
    interval=300,
    target=None,
    *,
    active_incidents=None,
):
    """Build a self-contained dark HTML report for a full or filtered check."""
    if not report:
        body = (
            '<div class="titlebar"><div><div class="eyebrow">O3GO Monitor</div>'
            "<h1>Проверок ещё нет</h1></div></div>"
            '<section class="panel">Нажмите «Проверить сейчас».</section>'
        )
        return _html_page("O3GO Monitor — нет проверок", "Нет данных", [], body)
    slow_ms = report.get("slow_response_ms", 1000)
    selected = [s for s in report["services"].values() if target in (None, s["id"], s["host"])]
    host_ids = {s["host"] for s in selected}
    if target in report["hosts"]:
        host_ids.add(target)
    hosts = [(host_id, host) for host_id, host in report["hosts"].items() if host_id in host_ids]
    generated = time.time()
    age = generated - report["finished"]
    stale = age > interval + 90
    counts = Counter(service.get("status") for service in selected)
    if not selected:
        overall_class, overall_text = "unknown", "Нет данных"
    elif counts.get("DOWN"):
        overall_class, overall_text = "down", "Есть недоступные сервисы"
    elif counts.get("RECOVERING"):
        overall_class, overall_text = "recovering", "Идёт восстановление"
    elif counts.get("OK") == len(selected):
        overall_class, overall_text = "ok", "Все сервисы в норме"
    else:
        overall_class, overall_text = "warn", "Есть замечания"

    if target in report["hosts"]:
        eyebrow = "Сервер"
        heading = report["hosts"][target].get("title", target)
    elif target in report["services"]:
        eyebrow = "Сервис"
        heading = report["services"][target].get("title", target)
    else:
        eyebrow = "Сводка"
        heading = f"Проверка #{report['id']}"
    initiator = str(report.get("initiator", "")).replace(" · ", ", ")
    meta = [escape(stamp(report["finished"], timezone)), escape(initiator)]
    if target is not None:
        meta.insert(0, f"Проверка #{report['id']}")
    meta.append(f"{report.get('duration_seconds', 0):.1f} с")
    if target in report["services"]:
        host_title = report["services"][target].get("host_title", "—")
        meta.insert(1, "Сервер " + escape(str(host_title)))
    titlebar = (
        '<div class="titlebar"><div>'
        f'<div class="eyebrow">{escape(eyebrow)}</div>'
        f"<h1>{escape(str(heading))}</h1>"
        '<div class="title-sub">' + "".join(f"<span>{item}</span>" for item in meta) + "</div>"
        "</div>"
        f'<div class="title-actions"><span class="status {overall_class}">{escape(overall_text)}</span></div>'
        "</div>"
    )
    parts = [titlebar]
    if stale:
        parts.append(
            f'<div class="banner stale">Данные устарели: возраст {escape(duration(age))}. '
            "Выполните /check.</div>"
        )
    paragraph = _summary_paragraph(report, selected, host_ids, slow_ms)
    if paragraph:
        parts.append(f'<p class="lead">{escape(paragraph)}</p>')
    stats = "".join(
        [
            _stat("Сервисов в норме", f"{counts.get('OK', 0)} / {len(selected)}", "check"),
            _stat("Серверов", f"{len(hosts):,}", "server"),
            _stat(
                "Открытых инцидентов",
                "—" if active_incidents is None else f"{active_incidents:,}",
                "history",
            ),
            _stat("Длительность", f"{report.get('duration_seconds', 0):.1f} с", "clock"),
        ]
    )
    parts.append(f'<section class="stats" id="summary" aria-label="Сводка">{stats}</section>')
    nav = [("summary", "Сводка")]
    if hosts:
        nav.append(("hosts", "Серверы"))
        parts.append('<section class="section" id="hosts">')
        parts.append(
            f'<div class="section-head"><h2>Серверы</h2><span class="section-count">{len(hosts)}</span></div>'
        )
        parts.append('<div class="host-grid">')
        parts.extend(_host_card_html(host, timezone) for _host_id, host in hosts)
        parts.append("</div></section>")
    if selected:
        nav.append(("services", "Сервисы"))
        parts.append('<section class="section" id="services">')
        parts.append(
            '<div class="section-head"><h2>Сервисы</h2>'
            f'<span class="section-note">порог медленного ответа {slow_ms:g} мс</span>'
            f'<span class="section-count">{len(selected)}</span></div>'
        )
        parts.append('<div class="service-grid">')
        parts.extend(_service_card_html(service, timezone, slow_ms) for service in selected)
        parts.append("</div></section>")
    return _html_page(
        f"O3GO Monitor — {heading}",
        f"Проверка #{report['id']}" if target is not None else "Сводка",
        nav,
        "\n".join(parts),
    )


def report_messages(
    report,
    timezone="Europe/Moscow",
    interval=300,
    target=None,
    *,
    active_incidents=None,
):
    """Readable summary, then each server and service as separate HTML messages."""
    if not report:
        return ["Проверок ещё нет. Нажмите «Проверить сейчас»."]
    slow_ms = report.get("slow_response_ms", 1000)
    age = time.time() - report["finished"]
    stale = age > interval + 90
    selected = [s for s in report["services"].values() if target in (None, s["id"], s["host"])]
    host_ids = {s["host"] for s in selected}
    if target in report["hosts"]:
        host_ids.add(target)
    context = f"Проверка #{report['id']}\n{stamp(report['finished'], timezone)}"
    if stale:
        context += "\n⚪ Данные устарели"
    summary = _summary_html(report, timezone, selected, host_ids, slow_ms, active_incidents)
    if stale:
        summary += "\n\n" + _plain(f"⚪ Данные устарели: возраст {duration(age)}")
    blocks = [summary]
    for host_id, host in report["hosts"].items():
        if host_id not in host_ids:
            continue
        blocks.append(host_text(host, timezone) + "\n\n" + _plain(context))
        for service in selected:
            if service["host"] == host_id:
                blocks.append(service_text(service, timezone, slow_ms=slow_ms) + "\n\n" + _plain(context))

    messages = []
    for block in blocks:
        parts = list(chunk_html(block))
        if len(parts) == 1:
            messages.extend(parts)
            continue
        heading, _, body = block.partition("\n")
        heading = next(chunk_html(heading, 500))
        body_parts = list(chunk_html(body, 2300))
        for index, part in enumerate(body_parts, 1):
            lead = (
                f"{heading}\nПроверка #{report['id']}\n"
                f"{stamp(report['finished'], timezone)}\n"
                f"Часть {index} из {len(body_parts)}"
            )
            if stale:
                lead += "\n⚪ Данные устарели"
            messages.append(lead + "\n\n" + part)
    return messages


def report_text(
    report,
    timezone="Europe/Moscow",
    interval=300,
    target=None,
    *,
    active_incidents=None,
):
    """Plain-text representation for the CLI, without Telegram HTML tags."""
    messages = report_messages(report, timezone, interval, target, active_incidents=active_incidents)
    return "\n\n".join(unescape(_TAG_RE.sub("", message)) for message in messages)


def incident_scope_title(scope, labels=None):
    if labels and scope in labels:
        return labels[scope]
    _kind, name = (scope.split(":", 1) + [scope])[:2]
    return name


def incident_category_label(category):
    if category in CATEGORY_LABELS:
        return CATEGORY_LABELS[category]
    if category.startswith("disk:"):
        parts = category.split(":", 2)
        if len(parts) == 3:
            source, metric = parts[1], parts[2]
            if metric == "free_pct":
                return f"мало места на {source}"
            if metric == "inode_free_pct":
                return f"мало inode на {source}"
            return f"диск {source}: {metric}"
    return category


def incident_title(row, scope_labels=None):
    scope = incident_scope_title(row.get("scope", ""), scope_labels)
    return f"{scope} — {incident_category_label(row.get('category', ''))}"


def incident_heading(row, scope_labels=None):
    icon = "✅" if row.get("closed") else ("🔴" if row.get("severity", 1) >= 2 else "🟠")
    return f"{icon} #{row['id']}\n{incident_title(row, scope_labels)}"


def incident_time_line(row, timezone="Europe/Moscow"):
    opened = row.get("opened") or 0
    if row.get("closed"):
        return f"Закрыт: {stamp(row['closed'], timezone)}\nДлился: {duration(row['closed'] - opened)}"
    return f"Открыт: {stamp(opened, timezone)}\nДлится: {duration(time.time() - opened)}"


def incident_card_text(row, timezone="Europe/Moscow", scope_labels=None):
    lines = [incident_heading(row, scope_labels), incident_time_line(row, timezone)]
    parts = [_plain("\n".join(lines))]
    code_lines = [
        f"важность: {row.get('severity', 1)} — "
        f"{SEVERITY_LABELS.get(row.get('severity', 1), row.get('severity'))}",
        f"категория: {row.get('category', '—')} — {incident_category_label(row.get('category', ''))}",
        f"область: {incident_scope_title(row.get('scope', ''), scope_labels)}",
        f"открыт: {stamp(row.get('opened'), timezone)}",
    ]
    if row.get("closed"):
        code_lines.append(f"закрыт: {stamp(row['closed'], timezone)}")
        code_lines.append(f"длительность: {duration(row['closed'] - (row.get('opened') or 0))}")
    else:
        code_lines.append(f"длительность: {duration(time.time() - (row.get('opened') or 0))}")
    parts.append(_pre(code_lines))
    detail = row.get("detail") or ""
    if detail:
        parts.append(detail if "<pre>" in detail or "<b>" in detail else _plain(detail))
    return "\n\n".join(parts)


def incident_list_text(rows, timezone="Europe/Moscow", scope_labels=None, active_count=None):
    if not rows:
        return "🕘 Инцидентов нет."
    header = "🕘 Инциденты"
    if active_count is not None:
        header += f"\nАктивных: {active_count}"
    lines = [header]
    for row in rows:
        lines.append(incident_heading(row, scope_labels))
        lines.append(incident_time_line(row, timezone))
        lines.append("")
    return _plain("\n".join(lines).rstrip())


def _visible_length(html_text):
    return _utf16_length(unescape(_TAG_RE.sub("", html_text)))


def _split_long_html_line(line, limit):
    pieces = []
    current = []
    size = 0
    for token in _HTML_TOKEN_RE.findall(line):
        if token.startswith("<"):
            visible = 0
        else:
            visible = _utf16_length(unescape(token))
        if current and size + visible > limit:
            pieces.append("".join(current))
            current = []
            size = 0
        current.append(token)
        size += visible
    if current or not pieces:
        pieces.append("".join(current))
    return pieces


def chunk_html(text, limit=3000):
    """Split Telegram HTML without breaking tags or a <pre> block."""
    if _visible_length(text) <= limit:
        yield text
        return
    raw_lines = text.split("\n")
    lines = []
    for line in raw_lines:
        if _visible_length(line) > limit:
            lines.extend(_split_long_html_line(line, limit))
        else:
            lines.append(line)

    current = []
    size = 0
    inside_pre = False
    for line in lines:
        line_size = _visible_length(line)
        separator = 1 if current else 0
        if current and size + separator + line_size > limit:
            if inside_pre:
                current.append("</pre>")
            yield "\n".join(current)
            current = []
            size = 0
            if inside_pre:
                if line.strip() == "</pre>":
                    inside_pre = False
                    continue
                current.append("<pre>")
                separator = 1
            else:
                separator = 0
        current.append(line)
        size += separator + line_size
        if "<pre>" in line:
            inside_pre = True
        if "</pre>" in line:
            inside_pre = False
    if current:
        yield "\n".join(current)


def chunks(text, limit=3000):
    """Bound UTF-16 length, keeping line boundaries and complete emoji."""
    if limit < 2:
        raise ValueError("Message limit must be at least two UTF-16 units")
    while text:
        size = 0
        end = 0
        for character in text:
            width = 2 if ord(character) > 0xFFFF else 1
            if size + width > limit:
                break
            size += width
            end += 1
        split = len(text) if end == len(text) else text.rfind("\n", 0, end + 1)
        if split <= 0:
            split = end
        yield text[:split]
        text = text[split:].lstrip("\n")
