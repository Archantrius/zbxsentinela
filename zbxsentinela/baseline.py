from __future__ import annotations

import pandas as pd

DEFAULT_RULES = {
    "cpu": ("min", 90.0),
    "memory": ("min", 90.0),
    "packet_loss": ("min", 20.0),
    "latency": ("mean", 150.0),
    "interface_errors": ("min", 2.0),
}


class ThresholdDetector:
    def __init__(self, rules: dict | None = None, window: str = "5min"):
        self.rules = rules or DEFAULT_RULES
        self.window = window
        self.ports_baseline: dict[str, float] = {}

    def fit(self, frames: dict[str, pd.DataFrame]) -> None:
        for dev, df in frames.items():
            if "ports_down" in df:
                self.ports_baseline[dev] = float(df["ports_down"].max())

    def score_device(self, device: str, df: pd.DataFrame) -> pd.DataFrame:
        res = pd.DataFrame(index=df.index)
        res["device"] = device
        reasons = pd.Series([[] for _ in range(len(df))], index=df.index, dtype=object)
        flag = pd.Series(False, index=df.index)

        for metric, (fn, thr) in self.rules.items():
            if metric not in df:
                continue
            roll = getattr(df[metric].rolling(self.window), fn)()
            hit = roll > thr
            flag |= hit
            for ts in hit[hit].index:
                reasons[ts] = reasons[ts] + [f"{metric}>{thr:g}"]

        if "packet_loss" in df:
            down = df["packet_loss"].ge(100).astype(int).rolling(3, min_periods=3).sum().eq(3)
            flag |= down
            for ts in down[down].index:
                reasons[ts] = reasons[ts] + ["indisponível (ICMP)"]

        if "ports_down" in df:
            base = self.ports_baseline.get(device, 0.0)
            link = df["ports_down"] > base
            flag |= link
            for ts in link[link].index:
                reasons[ts] = reasons[ts] + ["link down"]

        res["alert"] = flag
        res["reasons"] = reasons
        return res

    def score(self, frames: dict[str, pd.DataFrame]) -> pd.DataFrame:
        parts = [self.score_device(d, df) for d, df in frames.items()]
        out = pd.concat(parts) if parts else pd.DataFrame()
        out.index.name = "ts"
        return out.reset_index()
