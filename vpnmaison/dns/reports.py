"""Rapport hebdomadaire, le dimanche à 18 h."""

from __future__ import annotations

import datetime as dt
import time

from .devices import Devices
from .pihole import Pihole
from .store import Store
from .watch import Watch


class Reports:
    def __init__(self, pihole: Pihole, store: Store, devices: Devices, watch: Watch):
        self.pihole, self.store, self.devices, self.watch = pihole, store, devices, watch

    def _summary(self, start: float, end: float) -> dict:
        s = self.pihole.get(f"/api/stats/database/summary?from={start:.0f}&until={end:.0f}")
        return {"total": int(s.get("sum_queries") or 0), "blocked": int(s.get("sum_blocked") or 0)}

    def build(self) -> dict:
        end = time.time()
        start = end - 7 * 86400
        span = f"from={start:.0f}&until={end:.0f}"
        now, before = self._summary(start, end), self._summary(start - 7 * 86400, start)
        blocked = self.pihole.get(f"/api/stats/database/top_domains?{span}&blocked=true&count=5").get("domains", [])
        clients = self.pihole.get(f"/api/stats/database/top_clients?{span}&count=5").get("clients", [])
        data = self.store.read()
        report = {
            "time": end, "start": start, **now, "previous_total": before["total"], "previous_blocked": before["blocked"],
            "percent": round(100 * now["blocked"] / now["total"], 1) if now["total"] else 0,
            "top_blocked": [{"domain": d["domain"], "count": d["count"]} for d in blocked],
            "top_devices": [{"name": self.devices.label(c.get("ip") or "", c.get("name"))[0], "count": c["count"]}
                            for c in clients],
            "alerts": sum(1 for t, _ in data["recent"] if t >= start),
            "new_devices": [d["name"] for d in self.devices.all() if d["first_seen"] >= start and not d["vpn"]][:10],
        }
        with self.store.edit() as d:
            d["reports"] = ([report] + d["reports"])[:12]
        return report

    def tick(self) -> None:
        now = dt.datetime.now()
        data = self.store.read()
        if now.weekday() != 6 or now.hour < 18:
            return
        week = now.strftime("%G-%V")
        if data["report_week"] == week:
            return
        report = self.build()
        with self.store.edit() as d:
            d["report_week"] = week
        percent = str(report["percent"]).replace(".", ",")
        self.watch.report(f"report|{week}", "report", f"Rapport de la semaine : {report['total']} requêtes, "
                          f"{percent} % bloquées, {report['alerts']} alertes.")
