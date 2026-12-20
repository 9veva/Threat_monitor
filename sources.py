"""Чтение Suricata EVE и получение репутации IP."""

import json
import logging
from dataclasses import dataclass, field
from ipaddress import ip_address
from time import perf_counter

import pandas as pd
import requests

import settings as cfg

log = logging.getLogger("monitor.sources")


@dataclass
class Events:
    dns: list = field(default_factory=list)
    alerts: list = field(default_factory=list)
    destinations: set = field(default_factory=set)
    processed: int = 0
    skipped: int = 0
    read_error: bool = False


class SuricataReader:
    def __init__(self, path):
        self.path = path

    def read(self):
        events = Events()
        log.info("Чтение Suricata - %s", self.path)
        try:
            with self.path.open("rb") as stream:
                for line_no, raw in enumerate(stream, 1):
                    if not raw.strip():
                        continue
                    try:
                        row = json.loads(raw)
                        self._parse(row, events)
                        events.processed += 1
                        log.debug(
                            "Событие %s",
                            row["event_type"],
                            extra={"operation": "read_event", "details": {"input_line": line_no}},
                        )
                    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                        events.skipped += 1
                        log.warning(
                            "Suricata - пропущена строка %d",
                            line_no,
                            exc_info=True,
                            extra={"details": {"input_line": line_no}},
                        )
        except OSError:
            events.read_error = True
            log.exception("Не удалось прочитать журнал %s", self.path)
        log.info(
            "Suricata - событий %d, пропущено %d, DNS-запросов %d",
            events.processed,
            events.skipped,
            len(events.dns),
        )
        return events

    @staticmethod
    def _parse(row, events):
        kind = row["event_type"]
        if kind == "dns" and row["dns"]["type"] == "query":
            stamp = pd.to_datetime(row["timestamp"], utc=True)
            if not isinstance(stamp, pd.Timestamp):
                raise ValueError("Некорректное время")
            events.dns.append((str(ip_address(row["src_ip"])), stamp))
        elif kind == "flow":
            events.destinations.add(str(ip_address(row["dest_ip"])))
        elif kind == "alert":
            score = row["alert"].get("metadata", {}).get("cvss_score")
            if score is None or score == []:
                return
            value = float(score[0] if isinstance(score, list) else score)
            if not 0 <= value <= 10:
                raise ValueError("Некорректный CVSS")
            events.alerts.append((str(ip_address(row["src_ip"])), value))


def public_ip(ip):
    address = ip_address(ip)
    return (
        address.is_global
        and not address.is_reserved
        and not address.is_multicast
        and not address.is_loopback
        and not address.is_link_local
    )


class ReputationClient:
    """Общие правила проверки, обработки ошибок и учёта времени."""

    def __init__(self, key):
        self.key = key

    def check(self, destinations, live):
        if not live:
            return self._example(destinations)
        if not self.key:
            log.warning("%s - нет ключа, проверка пропущена", self.name)
            return {"status": "missing_key", "checks": {}}

        ips = sorted(ip for ip in destinations if public_ip(ip))
        log.info("%s - ключ загружен, публичных IP %d", self.name, len(ips))
        if not ips:
            log.warning("%s - нет публичных IP для проверки", self.name)
            return {"status": "no_public_ip", "checks": {}}

        checks = {}
        for ip in ips:
            checks[ip] = self.check_ip(ip)
            if checks[ip].get("http_status") in (401, 403, 429):
                break
        good = sum(item["status"] == "ok" for item in checks.values())
        status = "ok" if good == len(ips) else ("partial" if good else "error")
        return {"status": status, "checks": checks, "remaining": len(ips) - len(checks)}

    def _example(self, destinations):
        path = cfg.DATA_DIR / self.example
        try:
            data = json.loads(path.read_text(encoding="utf-8"))["data"]
            ip = data[self.ip_field]
            if ip not in destinations:
                log.warning("%s - адрес примера отсутствует в журнале", self.name)
                return {"status": "no_match", "checks": {}}
            result = self.parse(data)
            log.info("%s - локальный пример для %s", self.name, ip)
            return {"status": "example", "checks": {ip: {"status": "example", **result}}}
        except (OSError, ValueError, KeyError, TypeError):
            log.exception("%s - ошибка чтения %s", self.name, path)
            return {"status": "error", "checks": {}}

    def check_ip(self, ip):
        start = perf_counter()
        details = {"service": self.name, "ip": ip, "timeout_seconds": cfg.REQUEST_TIMEOUT}
        extra = {"operation": "api_request", "details": details}
        log.debug("Запрос %s для %s", self.name, ip, extra=extra)
        code = None
        result = {"status": "error"}
        level = logging.ERROR
        error = None
        try:
            response = self.request(ip)
            code = response.status_code
            if code == 200:
                data = response.json()["data"]
                if data[self.ip_field] != ip:
                    raise ValueError("Адрес в ответе не совпадает с запросом")
                result = {"status": "ok", **self.parse(data)}
                message = "HTTP 200"
                level = logging.INFO
            else:
                reason = {401: "проверьте ключ", 403: "нет доступа", 429: "исчерпана квота"}
                message = f"HTTP {code} - {reason.get(code, 'ошибка сервиса')}"
                if code == 429:
                    level = logging.WARNING
                details["error_type"] = "HTTPError"
                result["error"] = message
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            error = (type(exc), exc, exc.__traceback__)
            if isinstance(exc, requests.Timeout):
                message = "превышено время ожидания"
            elif code == 200:
                message = "некорректный ответ"
            else:
                message = "не удалось выполнить запрос"
            result["error"] = message

        elapsed = round((perf_counter() - start) * 1000, 1)
        result.update(http_status=code, duration_ms=elapsed)
        details.update(result)
        if result["status"] != "ok":
            details["action"] = "Продолжить анализ с доступными данными"
        log.log(
            level,
            "%s | %s | %s | %s мс",
            self.name,
            ip,
            message,
            elapsed,
            extra=extra,
            exc_info=error,
        )
        return result


class VirusTotalClient(ReputationClient):
    name = "VirusTotal"
    example = "virustotal.json"
    ip_field = "id"

    def request(self, ip):
        return requests.get(
            f"{cfg.VT_URL}/{ip}",
            headers={"x-apikey": self.key},
            timeout=cfg.REQUEST_TIMEOUT,
            allow_redirects=False,
        )

    @staticmethod
    def parse(data):
        count = data["attributes"]["last_analysis_stats"]["malicious"]
        if type(count) is not int or count < 0:
            raise ValueError("Некорректное число отметок")
        return {"malicious": count}


class AbuseIPDBClient(ReputationClient):
    name = "AbuseIPDB"
    example = "abuseipdb.json"
    ip_field = "ipAddress"

    def request(self, ip):
        return requests.get(
            cfg.ABUSE_URL,
            headers={"Key": self.key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=cfg.REQUEST_TIMEOUT,
            allow_redirects=False,
        )

    @staticmethod
    def parse(data):
        score, reports = data["abuseConfidenceScore"], data["totalReports"]
        if (
            type(score) is not int
            or not 0 <= score <= 100
            or type(reports) is not int
            or reports < 0
        ):
            raise ValueError("Некорректные данные AbuseIPDB")
        return {"abuseConfidenceScore": score, "totalReports": reports}
