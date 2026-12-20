"""Создаёт только синтетические входные данные для локальной проверки."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"


def sample_events():
    start = datetime(2026, 1, 1, 12, 59, 40, tzinfo=timezone.utc)
    rows = []

    def add(second, kind, src, dest, port, **details):
        rows.append(
            {
                "timestamp": (start + timedelta(seconds=second)).isoformat(),
                "event_type": kind,
                "src_ip": src,
                "dest_ip": dest,
                "dest_port": port,
                "proto": "UDP" if port == 53 else "TCP",
                **details,
            }
        )

    for host, (count, gap) in enumerate([(16, 3), (12, 5), (10, 8), (6, 9), (3, 15)], 1):
        src = f"10.18.0.{host}"
        for index in range(count):
            dns = {"id": host * 100 + index, "rrname": f"app{index}.example.test", "rrtype": "A"}
            add(host + index * gap, "dns", src, "10.18.0.53", 53, dns={"type": "query", **dns})

    for host, value in [(4, "7.8"), (5, "3.1")]:
        add(
            host * 4,
            "alert",
            f"10.18.0.{host}",
            "10.18.1.10",
            443,
            alert={"signature": "Учебное событие", "metadata": {"cvss_score": [value]}},
        )
    add(15, "flow", "10.18.0.1", "203.0.113.45", 443, flow={"state": "closed"})
    add(28, "flow", "10.18.0.2", "9.9.9.9", 53, flow={"state": "established"})
    return sorted(rows, key=lambda item: item["timestamp"])


def create_examples(folder):
    folder.mkdir(parents=True, exist_ok=True)
    vt = {"id": "203.0.113.45", "attributes": {"last_analysis_stats": {"malicious": 6}}}
    abuse = {"ipAddress": "203.0.113.45", "abuseConfidenceScore": 86, "totalReports": 14}
    files = {
        "eve.jsonl": "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in sample_events()),
        "virustotal.json": json.dumps({"data": vt}, indent=2) + "\n",
        "abuseipdb.json": json.dumps({"data": abuse}, indent=2) + "\n",
    }
    if any((folder / name).exists() for name in files):
        raise FileExistsError("В папке уже есть входные файлы. Данные сохранены без изменений.")
    for name, text in files.items():
        with (folder / name).open("x", encoding="utf-8") as stream:
            stream.write(text)


if __name__ == "__main__":
    try:
        create_examples(DATA)
    except OSError as error:
        raise SystemExit(str(error)) from None
    print("В папке data созданы учебные события и два примера ответов API.")
