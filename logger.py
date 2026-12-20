"""Общий журнал операций и короткие сообщения в терминале."""

import json
import logging
import traceback
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

import settings as cfg


def utc_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="milliseconds")


class JsonFormatter(logging.Formatter):
    def __init__(self, run_id):
        super().__init__()
        self.run_id = run_id

    def format(self, record):
        event = {
            "timestamp": utc_time(record.created),
            "level": record.levelname,
            "run_id": self.run_id,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "operation": getattr(record, "operation", record.funcName),
            "message": record.getMessage(),
            **getattr(record, "details", {}),
        }
        if record.exc_info:
            kind, exc, tb = record.exc_info
            event["error_type"] = kind.__name__
            if isinstance(exc, OSError) and exc.errno is not None:
                event["errno"] = exc.errno
                event["error_message"] = exc.strerror
                if exc.filename:
                    event["file"] = str(exc.filename)
            if isinstance(exc, json.JSONDecodeError):
                event.update(error_message=exc.msg, column=exc.colno)
            if isinstance(exc, KeyError) and exc.args:
                event["missing_field"] = str(exc.args[0])
            # Стек без аргументов запроса, локальных переменных и тела ответа.
            event["traceback"] = [
                f"{frame.f_code.co_filename}:{line} in {frame.f_code.co_name}"
                for frame, line in traceback.walk_tb(tb)
            ]
        return json.dumps(event, ensure_ascii=False)


class ConsoleFormatter(logging.Formatter):
    def formatException(self, exc_info):
        return f"  {exc_info[0].__name__} - подробности в журнале"


def setup_logging(run_id, debug=False):
    log = logging.getLogger("monitor")
    log.propagate = False
    for handler in log.handlers[:]:
        log.removeHandler(handler)
        handler.close()
    level = "DEBUG" if debug else cfg.LOG_LEVEL
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise SystemExit("Проверьте LOG_LEVEL в .env")

    log.setLevel(logging.DEBUG)
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(ConsoleFormatter("[%(asctime)s] %(levelname)-8s %(message)s", "%H:%M:%S"))
    log.addHandler(console)
    try:
        cfg.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        file = RotatingFileHandler(
            cfg.LOG_FILE,
            maxBytes=cfg.LOG_MAX_SIZE,
            backupCount=cfg.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file.setLevel(level)
        file.setFormatter(JsonFormatter(run_id))
        log.addHandler(file)
    except OSError:
        log.error("Не удалось открыть %s. Журнал доступен только в консоли", cfg.LOG_FILE)
