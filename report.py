"""Сохранение результатов анализа и диаграммы DNS."""

import json
import logging

import seaborn as sns
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator

import settings as cfg

log = logging.getLogger("monitor.report")


class ReportGenerator:
    def __init__(self, folder):
        self.folder = folder
        self.folder.mkdir(parents=True, exist_ok=True)

    def save_json(self, report):
        path = self.folder / "report.json"
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        log.info("Отчёт - %s", path)

    def save_chart(self, peaks):
        path = self.folder / "dns.png"
        top = list(peaks.items())[:5]
        fig = Figure(figsize=(8, 4.1), layout="constrained")
        ax = fig.subplots()
        ax.set_title(
            "Пиковая частота DNS-запросов",
            loc="left",
            fontsize=17,
            fontweight="bold",
            color="#163047",
            pad=18,
        )
        if not top:
            ax.text(0.5, 0.5, "DNS-запросов в журнале нет", ha="center", va="center")
            ax.set_axis_off()
        else:
            ips, counts = zip(*top)
            colors = {ip: "#C45325" if n >= cfg.DNS_LIMIT else "#147B7D" for ip, n in top}
            sns.barplot(
                x=list(counts),
                y=list(ips),
                hue=list(ips),
                palette=colors,
                ax=ax,
                dodge=False,
                width=0.56,
                saturation=1,
                errorbar=None,
                legend=False,
            )
            for row, n in enumerate(counts):
                ax.annotate(
                    str(n),
                    (n, row),
                    xytext=(6, 0),
                    textcoords="offset points",
                    va="center",
                    fontweight="bold",
                )
            ax.axvline(cfg.DNS_LIMIT, color="#67351B", linestyle="--")
            ax.text(
                cfg.DNS_LIMIT,
                1.015,
                f"Порог {cfg.DNS_LIMIT}",
                color="#67351B",
                ha="center",
                transform=ax.get_xaxis_transform(),
            )
            ax.set_xlim(0, max(cfg.DNS_LIMIT, max(counts)) * 1.15)
            ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=10))
            ax.set_xlabel("Максимум запросов за 60 секунд", labelpad=10)
            ax.set_axisbelow(True)
            ax.grid(axis="x", color="#E2E9ED")
            ax.spines[:].set_visible(False)
            ax.tick_params(length=0, pad=6, colors="#34495E")
        fig.savefig(path, dpi=160, bbox_inches="tight", pad_inches=0.25)
        log.info("График - %s", path)
