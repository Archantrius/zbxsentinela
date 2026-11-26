from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass

import pandas as pd

from .zabbix_api import ZabbixAPI

log = logging.getLogger(__name__)

NUMERIC_VALUE_TYPES = {"0", "3"}


def _wildcard(pattern: str) -> re.Pattern:
    return re.compile(re.escape(pattern).replace(r"\*", ".*"))


@dataclass
class ItemRef:
    itemid: str
    device: str
    metric: str
    key: str
    value_type: str
    scale: float


class ZabbixCollector:
    def __init__(self, api: ZabbixAPI, settings):
        self.api = api
        self.settings = settings
        self.metrics_cfg: dict = settings["metrics"]
        self._hosts: list[dict] | None = None
        self._items: dict[str, ItemRef] | None = None

    @property
    def hosts(self) -> list[dict]:
        if self._hosts is None:
            z = self.settings["zabbix"]
            self._hosts = self.api.hosts(groups=z.get("host_groups") or None, names=z.get("hosts") or None)
            log.info("%d hosts monitorados", len(self._hosts))
        return self._hosts

    @property
    def hostids(self) -> list[str]:
        return [h["hostid"] for h in self.hosts]

    def refresh(self) -> None:
        self._hosts = None
        self._items = None

    @property
    def items(self) -> dict[str, ItemRef]:
        if self._items is None:
            by_hostid = {h["hostid"]: h["host"] for h in self.hosts}
            refs: dict[str, ItemRef] = {}
            for metric, cfg in self.metrics_cfg.items():
                excludes = [_wildcard(x) for x in cfg.get("exclude", [])]
                done_hosts: set[str] = set()
                for pattern in cfg["keys"]:
                    matched: set[str] = set()
                    for it in self.api.items(self.hostids, pattern):
                        if (it["value_type"] not in NUMERIC_VALUE_TYPES or it["itemid"] in refs
                                or it["hostid"] in done_hosts
                                or any(rx.fullmatch(it["key_"]) for rx in excludes)):
                            continue
                        matched.add(it["hostid"])
                        refs[it["itemid"]] = ItemRef(
                            itemid=it["itemid"],
                            device=by_hostid.get(it["hostid"], it["hostid"]),
                            metric=metric,
                            key=it["key_"],
                            value_type=it["value_type"],
                            scale=float(cfg.get("scale", 1.0)),
                        )
                    done_hosts |= matched
            self._items = refs
            per_metric = pd.Series([r.metric for r in refs.values()]).value_counts().to_dict() if refs else {}
            log.info("%d itens mapeados: %s", len(refs), per_metric)
        return self._items

    def fetch(self, time_from: int, time_till: int | None = None) -> pd.DataFrame:
        time_till = time_till or int(time.time())
        items = self.items
        if not items:
            return pd.DataFrame(columns=["ts", "device", "metric", "itemid", "value"])

        rows: list[dict] = []
        for vt in NUMERIC_VALUE_TYPES:
            ids = [i for i, r in items.items() if r.value_type == vt]
            for k in range(0, len(ids), 500):
                rows.extend(self.api.history(ids[k : k + 500], int(vt), time_from, time_till))

        if not rows:
            return pd.DataFrame(columns=["ts", "device", "metric", "itemid", "value"])

        df = pd.DataFrame(rows)
        df["value"] = pd.to_numeric(df["value"], errors="coerce")
        df["ts"] = pd.to_datetime(df["clock"].astype(int), unit="s", utc=True)
        df["device"] = df["itemid"].map(lambda i: items[i].device)
        df["metric"] = df["itemid"].map(lambda i: items[i].metric)
        df["value"] = df["value"] * df["itemid"].map(lambda i: items[i].scale)
        return df[["ts", "device", "metric", "itemid", "value"]].dropna()

    def fetch_events(self, time_from: int) -> list[dict]:
        out = []
        for ev in self.api.problems(self.hostids, time_from):
            for h in ev.get("hosts", []):
                out.append(
                    {
                        "ts": pd.Timestamp(int(ev["clock"]), unit="s", tz="UTC"),
                        "device": h["host"],
                        "kind": "zabbix_problem",
                        "name": ev["name"],
                        "severity": int(ev.get("severity", 0)),
                        "resolved": ev.get("r_eventid", "0") != "0",
                    }
                )
        return out
