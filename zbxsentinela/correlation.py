from __future__ import annotations

import hashlib
import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd
import yaml

log = logging.getLogger(__name__)


class Topology:
    def __init__(self, data: dict | None = None):
        data = data or {}
        self.devices: dict[str, dict] = dict(data.get("devices") or {})
        self.adj: dict[str, set[str]] = defaultdict(set)
        self.link_ports: dict[frozenset, dict] = {}
        for link in data.get("links") or []:
            if isinstance(link, (list, tuple)):
                a, b = link[0], link[1]
                meta = {}
            else:
                a, b = link["a"], link["b"]
                meta = {k: v for k, v in link.items() if k not in {"a", "b"}}
            self.adj[a].add(b)
            self.adj[b].add(a)
            self.devices.setdefault(a, {})
            self.devices.setdefault(b, {})
            self.link_ports[frozenset((a, b))] = meta
        self.roots: list[str] = list(data.get("roots") or [])
        self.rings: dict[str, list[str]] = {
            r["name"]: list(r["devices"]) for r in (data.get("rings") or [])
        }
        self.parent: dict[str, str | None] = self._build_parents(data.get("upstream") or {})

    @classmethod
    def load(cls, path: str | Path) -> "Topology":
        p = Path(path)
        if not p.exists():
            log.warning("Arquivo de topologia %s não encontrado — correlação apenas temporal", p)
            return cls({})
        with p.open(encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh) or {})

    def _build_parents(self, overrides: dict[str, str]) -> dict[str, str | None]:
        parent: dict[str, str | None] = {r: None for r in self.roots}
        q = deque(self.roots)
        while q:
            node = q.popleft()
            for nb in sorted(self.adj[node]):
                if nb not in parent:
                    parent[nb] = node
                    q.append(nb)
        parent.update(overrides)
        return parent

    def __contains__(self, device: str) -> bool:
        return device in self.devices

    def ancestors(self, device: str) -> list[str]:
        out, seen = [], {device}
        cur = self.parent.get(device)
        while cur and cur not in seen:
            out.append(cur)
            seen.add(cur)
            cur = self.parent.get(cur)
        return out

    def depth(self, device: str) -> int:
        return len(self.ancestors(device))

    def children(self, device: str) -> list[str]:
        return [d for d, p in self.parent.items() if p == device]

    def descendants(self, device: str) -> set[str]:
        out, q = set(), deque(self.children(device))
        while q:
            n = q.popleft()
            if n not in out:
                out.add(n)
                q.extend(self.children(n))
        return out

    def ring_of(self, device: str) -> str | None:
        for name, members in self.rings.items():
            if device in members:
                return name
        return None

    def related(self, a: str, b: str) -> bool:
        if a == b:
            return True
        if a not in self or b not in self:
            return False
        if b in self.adj[a] or a in self.ancestors(b) or b in self.ancestors(a):
            return True
        pa = self.parent.get(a)
        if pa is not None and pa == self.parent.get(b):
            return True
        ra = self.ring_of(a)
        return ra is not None and ra == self.ring_of(b)


def alerts_to_episodes(scored: pd.DataFrame, max_gap: pd.Timedelta) -> list[dict]:
    if scored.empty or not scored["alert"].any():
        return []
    episodes = []
    for device, df in scored[scored["alert"]].sort_values("ts").groupby("device"):
        current = None
        for _, row in df.iterrows():
            if current and row["ts"] - current["end"] <= max_gap:
                current["end"] = row["ts"]
                current["points"] += 1
                if row["score"] > current["peak_score"]:
                    current.update(peak_score=float(row["score"]), contributors=row["contributors"],
                                   peak_values=row["values"])
                current["unreachable"] |= _unreachable(row["values"])
            else:
                if current:
                    episodes.append(current)
                current = {
                    "kind": "anomaly",
                    "device": device,
                    "start": row["ts"],
                    "end": row["ts"],
                    "points": 1,
                    "peak_score": float(row["score"]),
                    "contributors": row["contributors"],
                    "peak_values": row["values"],
                    "unreachable": _unreachable(row["values"]),
                }
        if current:
            episodes.append(current)
    return episodes


def _unreachable(values: dict) -> bool:
    loss = (values or {}).get("packet_loss")
    return loss is not None and loss >= 100


@dataclass
class Hypothesis:
    title: str
    device: str | None
    confidence: str
    evidence: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class Incident:
    id: str
    start: pd.Timestamp
    end: pd.Timestamp
    devices: list[str]
    events: list[dict]
    root_candidate: str | None = None
    severity: str = "média"
    hypotheses: list[Hypothesis] = field(default_factory=list)
    status: str = "aberto"
    diagnosis: str = ""
    diagnosis_source: str = "regras"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "devices": self.devices,
            "root_candidate": self.root_candidate,
            "severity": self.severity,
            "status": self.status,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "events": [_event_json(e) for e in self.events],
            "diagnosis": self.diagnosis,
            "diagnosis_source": self.diagnosis_source,
        }


def _event_json(e: dict) -> dict:
    out = {}
    for k, v in e.items():
        out[k] = v.isoformat() if isinstance(v, pd.Timestamp) else v
    return out


def _strong(ep: dict, metric: str, direction: str | None = None) -> bool:
    for c in ep.get("contributors") or []:
        if c.get("metric") == metric and c.get("strong"):
            if direction is None or c.get("direction") == direction:
                return True
    return False


class Correlator:
    def __init__(self, topology: Topology, window_minutes: int = 10, min_children: int = 2):
        self.topo = topology
        self.window = pd.Timedelta(minutes=window_minutes)
        self.min_children = min_children

    def group(self, events: list[dict]) -> list[list[dict]]:
        for e in events:
            e.setdefault("start", e.get("ts"))
            e.setdefault("end", e.get("ts"))
        events = sorted(events, key=lambda e: e["start"])

        clusters: list[list[dict]] = []
        cur_end = None
        for e in events:
            if clusters and e["start"] <= cur_end + self.window:
                clusters[-1].append(e)
                cur_end = max(cur_end, e["end"])
            else:
                clusters.append([e])
                cur_end = e["end"]

        groups: list[list[dict]] = []
        for cl in clusters:
            devices = sorted({e["device"] for e in cl})
            comp = {d: d for d in devices}

            def find(x):
                while comp[x] != x:
                    comp[x] = comp[comp[x]]
                    x = comp[x]
                return x

            for i, a in enumerate(devices):
                for b in devices[i + 1 :]:
                    if self.topo.related(a, b):
                        comp[find(a)] = find(b)
            by_root = defaultdict(list)
            for e in cl:
                by_root[find(e["device"])].append(e)
            groups.extend(by_root.values())
        return groups

    def analyze(self, events: list[dict], now: pd.Timestamp | None = None) -> Incident:
        start = min(e["start"] for e in events)
        end = max(e["end"] for e in events)
        devices = sorted({e["device"] for e in events})
        anchor = min(events, key=lambda e: (e["start"], e["device"]))
        iid = hashlib.sha1(f"{anchor['start'].isoformat()}|{anchor['device']}".encode()).hexdigest()[:12]
        inc = Incident(id=iid, start=start, end=end, devices=devices, events=events)

        anomalies = [e for e in events if e["kind"] == "anomaly"]
        by_dev: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            by_dev[e["device"]].append(e)
        unreachable = sorted({e["device"] for e in anomalies if e.get("unreachable")} |
                             {e["device"] for e in events if e["kind"] == "zabbix_problem"
                              and "unavailable" in e.get("name", "").lower()})
        hyps: list[Hypothesis] = []

        if unreachable:
            top = [d for d in unreachable if not any(a in unreachable for a in self.topo.ancestors(d))]
            for d in top:
                downstream = [x for x in unreachable if d in self.topo.ancestors(x)]
                if downstream:
                    hyps.append(Hypothesis(
                        title=f"Perda de conectividade a partir de {d}",
                        device=d,
                        confidence="alta",
                        evidence=[f"{d} sem resposta ICMP",
                                  f"{len(downstream)} dispositivo(s) a jusante também inacessível(is): "
                                  + ", ".join(sorted(downstream))],
                        actions=[f"Verificar alimentação e estado de {d}",
                                 f"Verificar o enlace entre {d} e {self.topo.parent.get(d) or 'seu equipamento a montante'}",
                                 "Os alertas dos dispositivos a jusante provavelmente são consequência"],
                    ))

        rings = defaultdict(list)
        for d in devices:
            r = self.topo.ring_of(d)
            if r:
                rings[r].append(d)
        ring_only = False
        for ring, members in rings.items():
            if len(members) < 2:
                continue
            ring_only = ring_only or len(members) == len(devices)
            port_change = [d for d in members if any(_strong(e, "ports_down") for e in by_dev[d])]
            lat = [d for d in members if any(_strong(e, "latency", "acima") or _strong(e, "packet_loss", "acima")
                                             for e in by_dev[d])]
            duration = end - start
            if not (port_change or (len(lat) >= 2 and duration <= pd.Timedelta(minutes=15))):
                continue
            if port_change and len(members) >= 3:
                conf = "alta"
            elif port_change or len(lat) >= 3:
                conf = "média"
            else:
                conf = "baixa"
            ev = [f"{len(members)} switches do anel '{ring}' afetados ao mesmo tempo: {', '.join(members)}"]
            if port_change:
                ev.append("Mudança no estado de portas em: " + ", ".join(port_change))
            if lat:
                ev.append("Picos de latência/perda em: " + ", ".join(lat))
            ev.append(f"Duração: {max(1, int(duration.total_seconds() // 60))} min")
            hyps.append(Hypothesis(
                title=f"Possível reconvergência do MSTP no anel '{ring}'",
                device=port_change[0] if port_change else members[0],
                confidence=conf,
                evidence=ev,
                actions=["Consultar contadores de mudança de topologia (TCN) nos switches do anel",
                         "Verificar qual porta mudou de papel/estado (ex.: show spanning-tree mst detail)",
                         "Procurar enlace instável (flapping) ou com erros físicos no anel"],
            ))

        err_devs = [d for d in devices if any(_strong(e, "interface_errors", "acima") for e in by_dev[d])]
        for d in err_devs:
            for nb in sorted(self.topo.adj.get(d, set())):
                if nb in err_devs and d < nb:
                    ports = self.topo.link_ports.get(frozenset((d, nb)), {})
                    hyps.append(Hypothesis(
                        title=f"Possível problema físico no enlace {d} — {nb}",
                        device=d,
                        confidence="alta",
                        evidence=[f"Erros de interface acima do habitual nos dois lados do enlace {d} — {nb}"]
                        + ([f"Portas: {ports.get('a_port', '?')} ↔ {ports.get('b_port', '?')}"] if ports else []),
                        actions=["Verificar CRC/erros de entrada nas duas portas do enlace",
                                 "Inspecionar transceptores, cordões e níveis óticos (DOM)",
                                 "Verificar divergência de duplex/velocidade e negociação"],
                    ))

        lca = self._lca(devices)
        covered = {h.device for h in hyps if h.device}
        cascade_roots = {h.device for h in hyps if h.title.startswith("Perda de conectividade")}
        if (lca and len(devices) >= 2 and not ring_only and lca not in covered
                and not any(lca in self.topo.ancestors(c) for c in cascade_roots)):
            below = [d for d in devices if d != lca]
            if lca in devices:
                hyps.append(Hypothesis(
                    title=f"Problema em {lca} afetando {len(below)} equipamento(s) a jusante",
                    device=lca,
                    confidence="alta",
                    evidence=[f"{lca} apresentou anomalia própria",
                              f"Dependem de {lca} e também foram afetados: {', '.join(below)}"],
                    actions=[f"Verificar CPU, memória e interfaces de {lca}",
                             f"Procurar loop de camada 2 ou tempestade de broadcast a partir de {lca}",
                             "Verificar se houve mudança de configuração recente"],
                ))
            elif len(below) >= self.min_children:
                direct = all(self.topo.parent.get(d) == lca for d in below)
                hyps.append(Hypothesis(
                    title=f"Ponto comum a montante: {lca} ou seus enlaces",
                    device=lca,
                    confidence="média" if direct else "baixa",
                    evidence=[f"Todos os afetados dependem de {lca}: {', '.join(below)}",
                              f"{lca} não apresentou anomalia própria (pode não estar monitorado "
                              "ou o problema está nos enlaces)"],
                    actions=[f"Verificar as portas de {lca} que atendem os afetados",
                             f"Verificar CPU e erros de interface de {lca}",
                             "Verificar se houve mudança de configuração recente"],
                ))

        if not hyps:
            d = max(devices, key=lambda x: max((e.get("peak_score", 0) for e in by_dev[x]), default=0))
            hyps.append(Hypothesis(
                title=f"Comportamento anômalo localizado em {d}",
                device=d,
                confidence="média" if len(devices) == 1 else "baixa",
                evidence=[f"Sem outros equipamentos relacionados afetados na janela de {int(self.window.total_seconds() // 60)} min"],
                actions=["Ver métricas que mais se afastaram do habitual no diagnóstico"],
            ))

        order = {"alta": 0, "média": 1, "baixa": 2}
        hyps.sort(key=lambda h: order[h.confidence])
        inc.hypotheses = hyps
        inc.root_candidate = hyps[0].device if hyps else devices[0]

        max_zbx = max((e.get("severity", 0) for e in events if e["kind"] == "zabbix_problem"), default=0)
        if unreachable or len(devices) >= 3 or max_zbx >= 4:
            inc.severity = "crítica"
        elif len(devices) >= 2 or max((e.get("peak_score", 0) for e in anomalies), default=0) > 0.7:
            inc.severity = "alta"
        else:
            inc.severity = "média"

        now = now or pd.Timestamp.now(tz="UTC")
        inc.status = "aberto" if end >= now - self.window else "encerrado"
        return inc

    def _lca(self, devices: list[str]) -> str | None:
        """Menor ancestral comum (um dispositivo conta como ancestral de si mesmo)."""
        if not devices or any(d not in self.topo.parent for d in devices):
            return None
        paths = [list(reversed([d] + self.topo.ancestors(d))) for d in devices]
        lca = None
        for nodes in zip(*paths):
            if all(n == nodes[0] for n in nodes):
                lca = nodes[0]
            else:
                break
        return lca

    def correlate(self, events: list[dict], now: pd.Timestamp | None = None) -> list[Incident]:
        if not events:
            return []
        groups = [g for g in self.group(events) if any(e["kind"] == "anomaly" for e in g)]
        return [self.analyze(g, now=now) for g in groups]
