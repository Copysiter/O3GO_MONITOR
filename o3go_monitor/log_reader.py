"""On-demand log analysis sent by the bot over SSH; standard library only."""

from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from .security import redact

TEXT_START = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+\[?([A-Z]+)\]?\s*(.*)")
ANY_START = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")
UUID = re.compile(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
LONG_HEX = re.compile(r"(?i)\b[0-9a-f]{16,}\b")
LONG_NUMBER = re.compile(r"(?<!\d)\d{4,}(?!\d)")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DATETIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
WHITESPACE = re.compile(r"\s+")
DEFAULT_LEVELS = {"WARNING", "ERROR", "CRITICAL", "FATAL"}


def event_time(value: str, source_timezone: str, legacy: bool) -> float:
    value = value.strip()
    malformed = bool(re.search(r"\.(?:%f|f)Z$", value))
    if malformed:
        if not legacy:
            raise ValueError("Legacy timestamp is disabled")
        value = re.sub(r"\.(?:%f|f)Z$", "", value)
    parsed = datetime.fromisoformat(value.replace(",", ".").replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=ZoneInfo(source_timezone))
    return parsed.timestamp()


def _clean_level(value) -> str:
    level = str(value or "").strip().upper()
    return "WARNING" if level == "WARN" else level


def _normalise(value) -> str:
    text = str(value or "").strip()
    text = UUID.sub("<uuid>", text)
    text = LONG_HEX.sub("<hex>", text)
    text = DATETIME.sub("<time>", text)
    text = IPV4.sub("<ip>", text)
    text = LONG_NUMBER.sub("<id>", text)
    text = redact(text)
    return WHITESPACE.sub(" ", text)


def _optional_text(value, limit: int) -> str:
    return redact(str(value or "")).strip()[:limit]


def _traceback_text(value) -> str:
    if not value:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        lines = []
        for frame in value:
            if isinstance(frame, dict):
                location = ":".join(str(item) for item in (frame.get("file"), frame.get("line")) if item)
                function = frame.get("function")
                lines.append(f"{location} in {function}" if function else location)
            else:
                lines.append(str(frame))
        return "\n".join(lines)
    return str(value)


def _exception_class(traceback: str) -> str:
    for line in reversed(traceback.splitlines()):
        candidate = line.strip()
        if ": " not in candidate or candidate.startswith("Traceback"):
            continue
        name = candidate.split(":", 1)[0].strip()
        if name and " " not in name:
            return name
    return ""


def _error_details(extra: dict) -> dict:
    error = extra.get("error")
    if isinstance(error, str):
        return {
            "error_type": "",
            "error_code": "",
            "error_msg": _normalise(error)[:4000],
            "http_status": "",
            "cause_types": "",
        }
    if not isinstance(error, dict):
        error = {}
    causes = error.get("cause_types") or []
    if isinstance(causes, list):
        causes = ", ".join(str(item) for item in causes if item)
    return {
        "error_type": _optional_text(error.get("type") or error.get("error_type"), 200),
        "error_code": _optional_text(error.get("code"), 300),
        "error_msg": _normalise(error.get("msg") or error.get("message"))[:4000],
        "http_status": _optional_text(error.get("http_status"), 40),
        "cause_types": _optional_text(causes, 1000),
    }


def _make_event(record: dict, *, component: str, timestamp: float, message: str, traceback: str):
    event = record.get("event") if isinstance(record.get("event"), dict) else {}
    extra = record.get("extra") if isinstance(record.get("extra"), dict) else {}
    details = _error_details(extra)
    traceback = _traceback_text(traceback or extra.get("traceback"))
    error_traceback = (
        _traceback_text((extra.get("error") or {}).get("traceback"))
        if isinstance(extra.get("error"), dict)
        else ""
    )
    combined_traceback = traceback or error_traceback
    level = _clean_level(record.get("level") or record.get("severity"))
    return {
        "ts": timestamp,
        "component": component,
        "level": level,
        "event_code": _optional_text(event.get("code"), 200),
        "event_name": _optional_text(event.get("name"), 300),
        "message": _normalise(message)[:4000],
        "traceback": _optional_text(combined_traceback, 8000),
        "exception": _exception_class(combined_traceback),
        **details,
    }


def _signature(event: dict):
    return (
        event["level"],
        event["component"],
        event["event_code"],
        event["event_name"],
        event["error_type"],
        event["error_code"],
        event["error_msg"],
        event["http_status"],
        event["cause_types"],
        event["exception"],
        event["message"],
    )


def _legacy_event(match, *, source_timezone: str, legacy: bool, component: str):
    try:
        timestamp = event_time(match[1], source_timezone, legacy)
    except ValueError:
        return None
    return _make_event(
        {"level": match[2], "message": match[3]},
        component=component,
        timestamp=timestamp,
        message=match[3],
        traceback="",
    )


def _finish(event: dict) -> dict:
    if event.get("traceback"):
        event["exception"] = _exception_class(event["traceback"]) or event.get("exception", "")
    return event


def _events(stream, *, component, source_timezone, legacy, levels):
    """Yield parsed error-like records, including multiline legacy tracebacks."""
    pending = None
    malformed = 0
    for raw in stream:
        line = raw.rstrip("\r\n")
        starts_record = line.startswith("{") or ANY_START.match(line)
        if starts_record and pending:
            yield _finish(pending)
            pending = None
        if line.startswith("{"):
            try:
                record = json.loads(line)
                level = _clean_level(record.get("level") or record.get("severity"))
                if level not in levels:
                    continue
                timestamp = event_time(str(record["timestamp"]), source_timezone, legacy)
                message = record.get("message") or record.get("msg") or ""
                pending = _make_event(
                    record | {"level": level},
                    component=component,
                    timestamp=timestamp,
                    message=str(message),
                    traceback="",
                )
            except (ValueError, KeyError, TypeError, AttributeError):
                malformed += 1
        else:
            match = TEXT_START.match(line)
            if match:
                level = _clean_level(match[2])
                if level not in levels:
                    continue
                pending = _legacy_event(
                    match,
                    source_timezone=source_timezone,
                    legacy=legacy,
                    component=component,
                )
                if pending is None:
                    malformed += 1
            elif pending is not None:
                if pending["traceback"]:
                    pending["traceback"] += "\n"
                pending["traceback"] += redact(line)
            elif line.strip():
                malformed += 1
    if pending:
        yield _finish(pending)
    if malformed:
        yield {"parse_errors": malformed}


def _writeable_stats(stats: dict, event: dict):
    signature = _signature(event)
    item = stats.get(signature)
    if item is None:
        stats[signature] = {
            **event,
            "count": 1,
            "first_ts": event["ts"],
            "last_ts": event["ts"],
        }
        return
    item["count"] += 1
    if event["ts"] < item["first_ts"]:
        item["first_ts"] = event["ts"]
    if event["ts"] > item["last_ts"]:
        item["last_ts"] = event["ts"]


def analyze_logs(settings: dict) -> dict:
    """Read active log files in full and return unique error-like event types.

    Only files without a date suffix are read. Nothing is written to disk.
    """
    if not settings.get("enabled", True):
        return {"disabled": True}
    directory = Path(settings["directory"])
    root = directory.resolve(strict=True)
    if root != directory.absolute():
        raise PermissionError("Log directory must not traverse symlinks")
    levels = {_clean_level(level) for level in settings.get("levels", DEFAULT_LEVELS)}
    files = []
    errors = []
    stats = {}
    level_counts = {}
    total = 0
    bytes_read = 0
    source_timezone = settings["source_timezone"]
    legacy = settings.get("legacy_timestamps", True)
    optional = set(settings.get("optional_components", []))
    for component, filename in settings["components"].items():
        path = root / filename
        if Path(filename).name != filename or filename in {".", ".."}:
            raise ValueError("Invalid log filename")
        if component in optional and not path.exists():
            continue
        try:
            if path.resolve(strict=True).parent != root:
                raise PermissionError("Log path leaves allowed directory")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise PermissionError("Log is not a regular file")
                with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as stream:
                    fd = None
                    records = 0
                    for event in _events(
                        stream,
                        component=component,
                        source_timezone=source_timezone,
                        legacy=legacy,
                        levels=levels,
                    ):
                        if "parse_errors" in event:
                            errors.append(f"{component}: непонятных строк {event['parse_errors']}")
                            continue
                        records += 1
                        total += 1
                        level = event["level"]
                        level_counts[level] = level_counts.get(level, 0) + 1
                        _writeable_stats(stats, event)
                files.append(
                    {
                        "component": component,
                        "name": filename,
                        "bytes": info.st_size,
                        "records": records,
                    }
                )
                bytes_read += info.st_size
            finally:
                if fd is not None:
                    os.close(fd)
        except (OSError, ValueError, TypeError) as exc:
            errors.append(f"{component}: файл {filename} недоступен или повреждён ({type(exc).__name__})")
    unique = sorted(stats.values(), key=lambda item: (-item["count"], -item["last_ts"]))
    return {
        "complete": not errors,
        "files": files,
        "errors": errors[:20],
        "bytes_read": bytes_read,
        "total": total,
        "levels": level_counts,
        "unique": unique,
    }
