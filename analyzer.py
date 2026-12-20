"""Правила обнаружения потенциальных угроз."""

import logging

import pandas as pd

import settings as cfg

log = logging.getLogger("monitor.analyzer")


class ThreatAnalyzer:
    def __init__(self, events):
        self.events = events

    def analyze_dns(self):
        """Пиковое число запросов каждого IP за любые 60 секунд."""
        log.info("Анализ DNS - порог %d за 60 секунд", cfg.DNS_LIMIT)
        table = pd.DataFrame(self.events.dns, columns=["ip", "time"]).sort_values("time")
        peaks = {}
        for ip, group in table.groupby("ip"):
            counts = group.set_index("time")["ip"].rolling("60s").count()
            peaks[ip] = int(counts.max())
        peaks = dict(sorted(peaks.items(), key=lambda pair: pair[1], reverse=True))
        alerts = [
            {"ip": ip, "reason": "Частые DNS-запросы", "peak_60s": count}
            for ip, count in peaks.items()
            if count >= cfg.DNS_LIMIT
        ]
        return peaks, alerts

    def analyze_alerts(self):
        """Оценка CVSS уже записана в метаданных учебного события."""
        return [
            {"ip": ip, "reason": "Высокая оценка CVSS", "cvss": score}
            for ip, score in self.events.alerts
            if score >= cfg.CVSS_LIMIT
        ]

    def analyze_reputation(self, vt, abuse):
        """Оба сервиса могут подтвердить одну угрозу для одного адреса."""
        alerts = []
        for ip in sorted(self.events.destinations):
            vt_result = vt["checks"].get(ip, {})
            abuse_result = abuse["checks"].get(ip, {})
            evidence = {}
            if vt_result.get("malicious", 0) >= cfg.VT_LIMIT:
                evidence["VirusTotal"] = vt_result["malicious"]
            if abuse_result.get("abuseConfidenceScore", 0) >= cfg.ABUSE_LIMIT:
                evidence["AbuseIPDB"] = abuse_result["abuseConfidenceScore"]
            if evidence:
                alerts.append(
                    {"ip": ip, "reason": "Подозрительная репутация IP", "evidence": evidence}
                )
        return alerts
