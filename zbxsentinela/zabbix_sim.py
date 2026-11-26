from __future__ import annotations

import csv
import logging
import hashlib
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import simulator
from .zabbix_api import ZabbixAPI
from .zabbix_sender import SenderValue, ZabbixSender

log = logging.getLogger(__name__)

SIM_TEMPLATE = "ZbxSentinela Simulator"
N_PORTS = 16

SIM_KEYS = {
    "cpu": "system.cpu.util",
    "memory": "vm.memory.util",
    "latency": "icmppingsec",
    "packet_loss": "icmppingloss",
    "traffic_in": "net.if.in[sim0]",
    "traffic_out": "net.if.out[sim0]",
    "interface_errors": "net.if.in.errors[sim0]",
}


def _uid(seed: str) -> str:
    h = hashlib.md5(f"zbxsentinela-sim/{seed}".encode()).hexdigest()
    return h[:12] + "4" + h[13:16] + "89ab"[int(h[16], 16) % 4] + h[17:]


def template_yaml() -> str:
    items = [
        ("CPU utilization", SIM_KEYS["cpu"], "FLOAT", "%"),
        ("Memory utilization", SIM_KEYS["memory"], "FLOAT", "%"),
        ("ICMP response time", SIM_KEYS["latency"], "FLOAT", "s"),
        ("ICMP loss", SIM_KEYS["packet_loss"], "FLOAT", "%"),
        ("Interface sim0: Bits received", SIM_KEYS["traffic_in"], "FLOAT", "bps"),
        ("Interface sim0: Bits sent", SIM_KEYS["traffic_out"], "FLOAT", "bps"),
        ("Interface sim0: Inbound errors", SIM_KEYS["interface_errors"], "FLOAT", ""),
    ] + [(f"Interface sim.{i}: Operational status", f"net.if.status[sim.{i}]", "UNSIGNED", "")
         for i in range(1, N_PORTS + 1)]
    lines = [
        "zabbix_export:",
        "  version: '7.0'",
        "  template_groups:",
        f"    - uuid: {_uid('group')}",
        "      name: Templates/ZbxSentinela",
        "  templates:",
        f"    - uuid: {_uid('template')}",
        f"      template: '{SIM_TEMPLATE}'",
        f"      name: '{SIM_TEMPLATE}'",
        "      description: 'Itens trapper que recebem métricas simuladas (zbxsentinela sim-zabbix).'",
        "      groups:",
        "        - name: Templates/ZbxSentinela",
        "      items:",
    ]
    for name, key, vtype, units in items:
        lines += [
            f"        - uuid: {_uid(key)}",
            f"          name: '{name}'",
            "          type: TRAP",
            f"          key: '{key}'",
            "          history: 31d",
            "          trends: '0'",
        ]
        if vtype != "UNSIGNED":
            lines.append(f"          value_type: {vtype}")
        if units:
            lines.append(f"          units: '{units}'")
        lines += ["          tags:", "            - tag: component", "              value: simulator"]
    return "\n".join(lines) + "\n"


def setup(api: ZabbixAPI, group: str, ng_template_yaml: str | None) -> list[str]:
    api.import_template(template_yaml())
    if ng_template_yaml:
        api.import_template(ng_template_yaml)
    tpl_names = [SIM_TEMPLATE] + (["ZbxSentinela"] if ng_template_yaml else [])
    tpls = api.call("template.get", {"output": ["templateid"], "filter": {"host": tpl_names}})

    grp = api.call("hostgroup.get", {"output": ["groupid"], "filter": {"name": [group]}})
    gid = grp[0]["groupid"] if grp else api.create_host_group(group)

    names = list(simulator.TOPOLOGY["devices"])
    existing = {h["host"] for h in api.call("host.get", {"output": ["host"], "filter": {"host": names}})}
    if existing:
        log.warning("Já existem hosts com estes nomes e eles não serão alterados: %s", ", ".join(sorted(existing)))
    for name in names:
        if name in existing:
            continue
        meta = simulator.TOPOLOGY["devices"][name]
        api.call("host.create", {
            "host": name,
            "groups": [{"groupid": gid}],
            "templates": [{"templateid": t["templateid"]} for t in tpls],
            "description": f"Host simulado pelo ZbxSentinela ({meta['role']}, {meta['vendor']})",
            "tags": [{"tag": "zbxsentinela", "value": "simulado"}],
        })
        log.info("Host simulado criado: %s", name)
    return names


def remove(api: ZabbixAPI) -> int:
    # "netguardian" era a tag usada antes da troca de nome do projeto
    hosts = api.call("host.get", {
        "output": ["hostid", "host"],
        "evaltype": 2,
        "tags": [{"tag": "zbxsentinela", "value": "simulado"}, {"tag": "netguardian", "value": "simulado"}],
        "filter": {"host": list(simulator.TOPOLOGY["devices"])},
    })
    if hosts:
        api.call("host.delete", [h["hostid"] for h in hosts])
    return len(hosts)


def has_history(api: ZabbixAPI, start: pd.Timestamp, end: pd.Timestamp) -> bool:
    host = api.call("host.get", {"output": ["hostid"], "filter": {"host": ["SW-CORE-01"]}})
    if not host:
        return False
    items = api.call("item.get", {"output": ["itemid"], "hostids": [host[0]["hostid"]],
                                  "filter": {"key_": SIM_KEYS["cpu"]}})
    if not items:
        return False
    hist = api.call("history.get", {"output": ["clock"], "history": 0, "itemids": [items[0]["itemid"]],
                                    "time_from": int(start.timestamp()), "time_till": int(end.timestamp()),
                                    "limit": 1})
    return bool(hist)


def frames_to_values(frames: dict[str, pd.DataFrame], metrics_cfg: dict) -> list[SenderValue]:
    out: list[SenderValue] = []
    for device, df in frames.items():
        has_ports = simulator.PROFILES[device].ports_down is not None
        for ts, row in df.iterrows():
            clock = int(ts.timestamp())
            for metric, key in SIM_KEYS.items():
                v = row.get(metric)
                if v is None or pd.isna(v):
                    continue
                scale = float(metrics_cfg.get(metric, {}).get("scale", 1.0)) or 1.0
                out.append(SenderValue(device, key, round(float(v) / scale, 6), clock))
            if has_ports and pd.notna(row.get("ports_down")):
                k = int(np.clip(round(row["ports_down"]), 0, N_PORTS))
                for i in range(1, N_PORTS + 1):
                    out.append(SenderValue(device, f"net.if.status[sim.{i}]", 2 if i <= k else 1, clock))
    out.sort(key=lambda v: v.clock)
    return out


def wait_until_accepted(sender: ZabbixSender, probe: SenderValue, timeout: int = 180) -> None:
    start = time.time()
    while True:
        res = sender.send([probe])
        if res.processed:
            return
        if time.time() - start > timeout:
            raise RuntimeError("O Zabbix não aceitou os valores. Os hosts simulados existem e o "
                               "servidor está acessível na porta 10051?")
        log.info("Aguardando o Zabbix ativar os itens novos...")
        time.sleep(10)


def send_all(sender: ZabbixSender, values: list[SenderValue], batch: int = 1000, progress=print) -> tuple[int, int]:
    ok = failed = 0
    total = len(values)
    for i in range(0, total, batch):
        res = sender.send(values[i : i + batch], batch=batch)
        ok += res.processed
        failed += res.failed
        if progress and (i // batch) % 20 == 0:
            progress(f"  {min(i + batch, total):>9,} / {total:,} valores".replace(",", "."))
    return ok, failed


def write_truth(faults: list[simulator.Fault], path: Path, append: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists() or not append
    with path.open("a" if append else "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["name", "kind", "devices", "start", "end", "description"])
        for f in faults:
            w.writerow([f.name, f.kind, ";".join(f.devices), f.start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        f.end.strftime("%Y-%m-%dT%H:%M:%SZ"), f.description])


def schedule_fault(name: str, start: pd.Timestamp) -> simulator.Fault:
    base = {f.name: f for f in simulator.default_faults(start)}
    if name not in base:
        raise ValueError(f"Falha desconhecida: {name}. Use uma de: {', '.join(base)}")
    f = base[name]
    dur = f.end - f.start
    return simulator.Fault(f"{f.name}-live", f.kind, f.devices, start, start + dur, f.description)


def live_loop(sender: ZabbixSender, metrics_cfg: dict, freq: str, faults: list[simulator.Fault],
              stop_after: pd.Timestamp | None = None) -> None:
    step = pd.Timedelta(freq)
    last = None
    while True:
        now = pd.Timestamp.now(tz="UTC").floor(freq)
        if last is None or now > last:
            seed = int(now.timestamp() // 60) % 1_000_000
            window = simulator.normal_traffic(now - step * 10, now + step, freq, seed)
            active = [f for f in faults if f.start <= now < f.end]
            if active:
                window = simulator.inject(window, active, seed=seed + 1)
            frames = {d: df.loc[[now]] for d, df in window.items()}
            res = sender.send(frames_to_values(frames, metrics_cfg), batch=1000)
            tag = f" · falha ativa: {', '.join(f.name + ' ' + f.kind for f in active)}" if active else ""
            print(f"{now.tz_convert('America/Sao_Paulo'):%H:%M}  {res.processed} valores enviados{tag}", flush=True)
            last = now
        if stop_after is not None and now >= stop_after:
            return
        time.sleep(max(1.0, (now + step - pd.Timestamp.now(tz="UTC")).total_seconds() + 2))
