from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

TZ = "America/Sao_Paulo"

TOPOLOGY = {
    "roots": ["RT-BORDA-01"],
    "devices": {
        "RT-BORDA-01": {"role": "router", "vendor": "Cisco"},
        "SW-CORE-01": {"role": "core", "vendor": "Huawei"},
        "SW-DIST-01": {"role": "distribution", "vendor": "Datacom"},
        "SW-DIST-02": {"role": "distribution", "vendor": "HPE Aruba"},
        "SW-DIST-03": {"role": "distribution", "vendor": "Datacom"},
        "SW-DIST-04": {"role": "distribution", "vendor": "Cisco"},
        "SW-ACC-01": {"role": "access", "vendor": "HPE Aruba"},
        "SW-ACC-02": {"role": "access", "vendor": "TP-Link"},
        "SW-ACC-03": {"role": "access", "vendor": "Datacom"},
        "SW-ACC-04": {"role": "access", "vendor": "Cisco"},
        "AP-BLOCO-A": {"role": "ap", "vendor": "Ubiquiti"},
        "SRV-DNS-01": {"role": "server", "vendor": "Linux"},
        "SRV-WEB-01": {"role": "server", "vendor": "Linux"},
    },
    "links": [
        ["RT-BORDA-01", "SW-CORE-01"],
        {"a": "SW-CORE-01", "b": "SW-DIST-01", "a_port": "XGE0/0/1", "b_port": "ten-gig 1/1/1"},
        {"a": "SW-DIST-01", "b": "SW-DIST-02", "a_port": "ten-gig 1/1/2", "b_port": "1/A1"},
        {"a": "SW-DIST-02", "b": "SW-DIST-03", "a_port": "1/A2", "b_port": "ten-gig 1/1/1"},
        {"a": "SW-DIST-03", "b": "SW-DIST-04", "a_port": "ten-gig 1/1/2", "b_port": "Te1/1/1"},
        {"a": "SW-DIST-04", "b": "SW-CORE-01", "a_port": "Te1/1/2", "b_port": "XGE0/0/2"},
        ["SW-DIST-01", "SW-ACC-01"],
        ["SW-DIST-01", "SW-ACC-02"],
        ["SW-DIST-02", "SW-ACC-03"],
        ["SW-DIST-03", "SW-ACC-04"],
        ["SW-ACC-01", "AP-BLOCO-A"],
        ["SW-CORE-01", "SRV-DNS-01"],
        ["SW-CORE-01", "SRV-WEB-01"],
    ],
    "rings": [
        {"name": "anel-mstp-campus",
         "devices": ["SW-CORE-01", "SW-DIST-01", "SW-DIST-02", "SW-DIST-03", "SW-DIST-04"]}
    ],
}


@dataclass
class Profile:
    traffic: float
    cpu_base: float
    cpu_load: float
    mem: float
    lat: float
    ports_down: float | None = None
    ports_daytime: float = 0.0


PROFILES = {
    "RT-BORDA-01": Profile(800, 15, 20, 45, 0.8, 0),
    "SW-CORE-01": Profile(1500, 10, 12, 38, 0.6, 1),
    "SW-DIST-01": Profile(500, 12, 10, 34, 1.1, 0),
    "SW-DIST-02": Profile(420, 14, 9, 41, 1.3, 0),
    "SW-DIST-03": Profile(380, 11, 10, 36, 1.2, 0),
    "SW-DIST-04": Profile(600, 13, 11, 47, 1.0, 0),
    "SW-ACC-01": Profile(140, 8, 15, 28, 1.8, 4, 6),
    "SW-ACC-02": Profile(90, 9, 12, 31, 2.1, 6, 8),
    "SW-ACC-03": Profile(120, 7, 14, 26, 2.0, 5, 7),
    "SW-ACC-04": Profile(110, 10, 13, 39, 1.9, 3, 5),
    "AP-BLOCO-A": Profile(45, 10, 25, 50, 2.4),
    "SRV-DNS-01": Profile(25, 5, 10, 40, 0.4),
    "SRV-WEB-01": Profile(130, 15, 30, 55, 0.4),
}


@dataclass
class Fault:
    name: str
    kind: str
    devices: list[str]
    start: pd.Timestamp
    end: pd.Timestamp
    description: str
    params: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "devices": self.devices,
                "start": self.start.isoformat(), "end": self.end.isoformat(),
                "description": self.description}


def load_curve(idx: pd.DatetimeIndex) -> np.ndarray:
    local = idx.tz_convert(TZ)
    h = local.hour + local.minute / 60.0
    g = lambda mu, s: np.exp(-0.5 * ((h - mu) / s) ** 2)
    day = 0.9 * g(10, 2.2) + g(15, 2.5) + 0.6 * g(20, 1.5)
    load = 0.08 + 0.92 * np.clip(day, 0, 1)
    weekend = local.dayofweek >= 5
    return np.where(weekend, load * 0.35, load)


def _ar_noise(rng: np.random.Generator, n: int, phi: float = 0.9, sigma: float = 0.05) -> np.ndarray:
    e = rng.normal(0, sigma, n)
    out = np.empty(n)
    acc = 0.0
    for i in range(n):
        acc = phi * acc + e[i]
        out[i] = acc
    return out


def normal_traffic(start, end, freq: str = "2min", seed: int = 7) -> dict[str, pd.DataFrame]:
    idx = pd.date_range(start, end, freq=freq, tz="UTC", inclusive="left")
    n = len(idx)
    load = load_curve(idx)
    frames = {}
    for i, (dev, p) in enumerate(PROFILES.items()):
        rng = np.random.default_rng(seed * 1000 + i)
        lf = np.clip(load * (1 + _ar_noise(rng, n, 0.92, 0.04)), 0.02, None)
        traffic_in = p.traffic * lf * (1 + rng.normal(0, 0.05, n))
        traffic_out = p.traffic * 0.35 * lf * (1 + rng.normal(0, 0.07, n))
        cpu = p.cpu_base + p.cpu_load * lf + rng.normal(0, 1.5, n)
        cpu += (rng.random(n) < 0.004) * rng.uniform(5, 15, n)
        mem = p.mem + _ar_noise(rng, n, 0.995, 0.03) + rng.normal(0, 0.3, n)
        lat = p.lat * (1 + 0.25 * lf) + np.abs(rng.normal(0, p.lat * 0.12, n))
        lat += (rng.random(n) < 0.003) * rng.uniform(3, 12, n)
        loss = (rng.random(n) < 0.002) * 10.0
        errors = rng.poisson(0.3, n) / 120.0
        cols = {
            "cpu": np.clip(cpu, 0, 100),
            "memory": np.clip(mem, 0, 100),
            "latency": lat,
            "packet_loss": loss,
            "traffic_in": np.clip(traffic_in, 0, None),
            "traffic_out": np.clip(traffic_out, 0, None),
            "interface_errors": errors,
        }
        if p.ports_down is not None:
            pdn = p.ports_down + np.round(p.ports_daytime * (1 - np.clip(load * 1.1, 0, 1)))
            pdn += (rng.random(n) < 0.003) * 1
            cols["ports_down"] = pdn
        frames[dev] = pd.DataFrame(cols, index=idx)
    return frames


def _first_local_hour(after: pd.Timestamp, hour: int) -> pd.Timestamp:
    t = after.tz_convert(TZ).normalize() + pd.Timedelta(hours=hour)
    while t <= after.tz_convert(TZ):
        t += pd.Timedelta(days=1)
    return t.tz_convert("UTC")


def default_faults(test_start: pd.Timestamp) -> list[Fault]:
    h = lambda x: test_start + pd.Timedelta(hours=x)
    m = lambda x: pd.Timedelta(minutes=x)
    night = _first_local_hour(test_start, 3)
    return [
        Fault("F1", "cpu_overload", ["SW-DIST-02"], h(6), h(6) + m(30),
              "CPU sobe de ~20% para 60–70% (abaixo do limite fixo de 90%)"),
        Fault("F2", "night_exfiltration", ["SRV-DNS-01"], night, night + m(40),
              "Tráfego de saída de horário comercial às 3h da manhã"),
        Fault("F3", "memory_leak", ["SRV-WEB-01"], h(14), h(17),
              "Memória cresce de ~55% para ~85% em 3 horas"),
        Fault("F4", "link_degradation", ["SW-ACC-03"], h(20), h(20) + m(40),
              "Latência +25 ms e perda de 10–20% (tc netem), abaixo dos limites"),
        Fault("F5", "broadcast_storm", ["SW-ACC-01", "AP-BLOCO-A"], h(27), h(27) + m(20),
              "Loop de camada 2: CPU >90%, tráfego x4, perda e latência altas"),
        Fault("F6", "mstp_reconvergence", ["SW-DIST-02", "SW-DIST-03", "SW-DIST-01", "SW-DIST-04"],
              h(33), h(33) + m(8),
              "Enlace DIST-02—DIST-03 oscilando: portas mudam de estado e o anel reconverge"),
        Fault("F7", "physical_errors", ["SW-CORE-01", "SW-DIST-04"], h(38), h(38) + m(30),
              "Erros de CRC de 1–3/s nos dois lados do enlace (transceptor degradado)"),
        Fault("F8", "upstream_down", ["SW-DIST-01", "SW-ACC-01", "SW-ACC-02", "AP-BLOCO-A"],
              h(44), h(44) + m(15),
              "SW-DIST-01 desliga; os equipamentos a jusante ficam inacessíveis"),
    ]


def inject(frames: dict[str, pd.DataFrame], faults: list[Fault], seed: int = 99) -> dict[str, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    frames = {k: v.copy() for k, v in frames.items()}

    def win(dev, f):
        df = frames[dev]
        return df, (df.index >= f.start) & (df.index < f.end)

    for f in faults:
        if f.kind == "cpu_overload":
            df, w = win(f.devices[0], f)
            df.loc[w, "cpu"] = rng.uniform(60, 70, w.sum())
        elif f.kind == "night_exfiltration":
            df, w = win(f.devices[0], f)
            df.loc[w, "traffic_out"] = PROFILES[f.devices[0]].traffic * rng.uniform(0.8, 1.0, w.sum())
            df.loc[w, "cpu"] += rng.uniform(4, 8, w.sum())
        elif f.kind == "memory_leak":
            df, w = win(f.devices[0], f)
            df.loc[w, "memory"] = np.linspace(56, 86, w.sum()) + rng.normal(0, 0.3, w.sum())
        elif f.kind == "link_degradation":
            df, w = win(f.devices[0], f)
            df.loc[w, "latency"] += rng.uniform(20, 30, w.sum())
            df.loc[w, "packet_loss"] = rng.choice([10.0, 10.0, 20.0, 0.0], w.sum())
        elif f.kind == "broadcast_storm":
            df, w = win(f.devices[0], f)
            df.loc[w, "cpu"] = rng.uniform(92, 98, w.sum())
            df.loc[w, "traffic_in"] *= 4
            df.loc[w, "traffic_out"] *= 4
            df.loc[w, "packet_loss"] = rng.choice([10.0, 20.0, 30.0], w.sum())
            df.loc[w, "latency"] = rng.uniform(40, 60, w.sum())
            for dev in f.devices[1:]:
                d2, w2 = win(dev, f)
                d2.loc[w2, "latency"] += rng.uniform(30, 50, w2.sum())
                d2.loc[w2, "packet_loss"] = rng.choice([10.0, 20.0], w2.sum())
                d2.loc[w2, "cpu"] += rng.uniform(15, 25, w2.sum())
        elif f.kind == "mstp_reconvergence":
            a, b = f.devices[0], f.devices[1]
            for dev in (a, b):
                df, w = win(dev, f)
                pos = np.flatnonzero(w)
                df.iloc[pos[::2], df.columns.get_loc("ports_down")] += 1
                df.loc[w, "interface_errors"] += rng.uniform(2, 6, w.sum())
            for dev in f.devices:
                df, w = win(dev, f)
                pos = np.flatnonzero(w)[:3]
                df.iloc[pos, df.columns.get_loc("latency")] += rng.uniform(20, 80, len(pos))
                df.iloc[pos, df.columns.get_loc("packet_loss")] = rng.choice([20.0, 40.0], len(pos))
        elif f.kind == "physical_errors":
            for dev in f.devices:
                df, w = win(dev, f)
                df.loc[w, "interface_errors"] = rng.uniform(1, 3, w.sum())
        elif f.kind == "upstream_down":
            for dev in f.devices:
                df, w = win(dev, f)
                snmp = [c for c in df.columns if c not in ("latency", "packet_loss")]
                df.loc[w, snmp] = np.nan
                df.loc[w, "latency"] = 0.0
                df.loc[w, "packet_loss"] = 100.0
            core = frames["SW-CORE-01"]
            wc = (core.index >= f.start) & (core.index < f.end)
            core.loc[wc, "ports_down"] += 1
    return frames


def dataset(train_days: float = 14, test_days: float = 2, freq: str = "2min",
            end: pd.Timestamp | None = None, seed: int = 7):
    """Retorna (treino, teste, falhas). ``end`` padrão = agora (arredondado)."""
    end = (end or pd.Timestamp.now(tz="UTC")).floor(freq)
    test_start = end - pd.Timedelta(days=test_days)
    train_start = test_start - pd.Timedelta(days=train_days)
    full = normal_traffic(train_start, end, freq, seed)
    train = {d: df[df.index < test_start] for d, df in full.items()}
    test = {d: df[df.index >= test_start] for d, df in full.items()}
    faults = [f for f in default_faults(test_start) if f.start < end]
    test = inject(test, faults, seed=seed + 1)
    return train, test, faults
