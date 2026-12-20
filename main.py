"""Threat_monitor - мониторинг угроз по журналу Suricata и репутации IP."""

import argparse
import logging
from pathlib import Path
from time import perf_counter, time
from uuid import uuid4

import settings as cfg
from analyzer import ThreatAnalyzer
from logger import setup_logging, utc_time
from report import ReportGenerator
from sources import AbuseIPDBClient, SuricataReader, VirusTotalClient

log = logging.getLogger("monitor.main")


def run(args, run_id):
    mode = "live" if args.live else "demo"
    started = utc_time(time())
    log.info(
        "Threat_monitor | %s | %s | %s",
        mode,
        run_id,
        started,
        extra={"operation": "start", "details": {"mode": mode}},
    )
    limits = {
        "dns_60s": cfg.DNS_LIMIT,
        "cvss": cfg.CVSS_LIMIT,
        "malicious": cfg.VT_LIMIT,
        "abuse_score": cfg.ABUSE_LIMIT,
    }
    log.info("Настройки загружены", extra={"operation": "settings", "details": limits})
    if args.log == cfg.DATA_DIR / "eve.jsonl" and not args.log.exists():
        log.error("Нет data/eve.jsonl. Укажите --log или создайте учебные данные через demo.py")
    events = SuricataReader(args.log).read()
    if events.processed == 0:
        log.critical("Нет доступных событий. Для проверки IP нужен журнал с событиями flow")
        return 1

    analyzer = ThreatAnalyzer(events)
    peaks, alerts = analyzer.analyze_dns()
    alerts.extend(analyzer.analyze_alerts())
    vt = VirusTotalClient(cfg.VT_API_KEY).check(events.destinations, args.live)
    abuse = AbuseIPDBClient(cfg.ABUSE_API_KEY).check(events.destinations, args.live)
    alerts.extend(analyzer.analyze_reputation(vt, abuse))
    for alert in alerts:
        log.warning(
            "%s | %s", alert["ip"], alert["reason"], extra={"operation": "alert", "details": alert}
        )

    expected = "ok" if args.live else "example"
    partial = (
        events.read_error
        or events.skipped > 0
        or any(service["status"] != expected for service in (vt, abuse))
    )
    status = "partial" if partial else "ok"
    report = {
        "run_id": run_id,
        "started_utc": started,
        "mode": mode,
        "status": status,
        "thresholds": limits,
        "Suricata": {
            "events": events.processed,
            "skipped": events.skipped,
            "read_error": events.read_error,
            "dns_queries": len(events.dns),
            "dns_peaks": peaks,
            "destinations": sorted(events.destinations),
        },
        "VirusTotal": vt,
        "AbuseIPDB": abuse,
        "alert_count": len(alerts),
        "alerts": alerts,
    }
    log.info("Уведомлений - %d. Сохранение результатов", len(alerts))
    output = ReportGenerator(cfg.OUTPUT_DIR / mode)
    output.save_json(report)
    output.save_chart(peaks)
    return 2 if partial else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Обратиться к API вместо примеров")
    parser.add_argument("--log", type=Path, default=cfg.SURICATA_LOG, help="Путь к журналу EVE")
    parser.add_argument("--debug", action="store_true", help="Подробный журнал операций")
    args = parser.parse_args()
    run_id = uuid4().hex[:12]
    setup_logging(run_id, args.debug)
    start = perf_counter()
    try:
        code = run(args, run_id)
    except Exception:
        log.critical("Ошибка обработки данных или сохранения результатов", exc_info=True)
        code = 1
    ms = round((perf_counter() - start) * 1000, 1)
    result = {0: "завершено", 1: "ошибка", 2: "частичные данные"}[code]
    log.info(
        "Итог - %s | %s мс",
        result,
        ms,
        extra={"operation": "finish", "details": {"exit_code": code, "duration_ms": ms}},
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
