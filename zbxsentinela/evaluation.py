from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from .simulator import Fault


def episodes(alerts: pd.DataFrame, freq: str) -> list[dict]:
    """alerts: colunas ts, device, alert."""
    out = []
    gap = pd.Timedelta(freq) * 1.5
    for dev, df in alerts[alerts["alert"]].sort_values("ts").groupby("device"):
        cur = None
        for ts in df["ts"]:
            if cur and ts - cur["end"] <= gap:
                cur["end"] = ts
            else:
                if cur:
                    out.append(cur)
                cur = {"device": dev, "start": ts, "end": ts}
        if cur:
            out.append(cur)
    return out


@dataclass
class Report:
    name: str
    precision: float
    recall: float
    false_positives: int
    fp_per_day: float
    mean_ttd_min: float | None
    per_fault: dict[str, float | None]
    n_episodes: int


def evaluate(name: str, alerts: pd.DataFrame, faults: list[Fault], freq: str,
             days: float, tolerance_min: int = 10) -> Report:
    eps = episodes(alerts, freq)
    tol = pd.Timedelta(minutes=tolerance_min)

    def matches(ep, f):
        return ep["device"] in f.devices and ep["start"] <= f.end + tol and ep["end"] >= f.start

    tp_eps = [ep for ep in eps if any(matches(ep, f) for f in faults)]
    fp = len(eps) - len(tp_eps)
    per_fault: dict[str, float | None] = {}
    for f in faults:
        hits = [ep for ep in eps if matches(ep, f)]
        if hits:
            first = min(max(ep["start"], f.start) for ep in hits)
            per_fault[f.name] = (first - f.start).total_seconds() / 60.0
        else:
            per_fault[f.name] = None
    detected = [v for v in per_fault.values() if v is not None]
    return Report(
        name=name,
        precision=len(tp_eps) / len(eps) if eps else 0.0,
        recall=len(detected) / len(faults) if faults else 0.0,
        false_positives=fp,
        fp_per_day=fp / days if days else 0.0,
        mean_ttd_min=sum(detected) / len(detected) if detected else None,
        per_fault=per_fault,
        n_episodes=len(eps),
    )


def format_reports(reports: list[Report], faults: list[Fault]) -> str:
    def pct(x):
        return f"{x * 100:5.1f}%"

    lines = ["", "Comparação geral", "-" * 72,
             f"{'Detector':<28}{'Precisão':>10}{'Recall':>9}{'FP':>6}{'FP/dia':>8}{'TTD médio':>11}"]
    for r in reports:
        ttd = f"{r.mean_ttd_min:.1f} min" if r.mean_ttd_min is not None else "—"
        lines.append(f"{r.name:<28}{pct(r.precision):>10}{pct(r.recall):>9}{r.false_positives:>6}"
                     f"{r.fp_per_day:>8.1f}{ttd:>11}")
    lines += ["", "Detecção por falha (minutos até o primeiro alerta; — = não detectada)", "-" * 72]
    header = f"{'Falha':<6}{'Tipo':<22}" + "".join(f"{r.name[:16]:>17}" for r in reports)
    lines.append(header)
    for f in faults:
        row = f"{f.name:<6}{f.kind:<22}"
        for r in reports:
            v = r.per_fault.get(f.name)
            row += f"{('—' if v is None else f'{v:.0f}'):>17}"
        lines.append(row)
    lines.append("")
    for f in faults:
        lines.append(f"  {f.name}: {f.description}")
    return "\n".join(lines)
