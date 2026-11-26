from __future__ import annotations

import numpy as np
import pandas as pd

TIME_FEATURES = ["hour_sin", "hour_cos", "weekend"]


def _aggregate(group: pd.Series, how: str) -> float:
    if how == "count_eq_2":
        return float((group >= 1.5).sum())
    if how == "sum":
        return float(group.sum(min_count=1)) if group.notna().any() else np.nan
    if how == "max":
        return float(group.max())
    if how == "min":
        return float(group.min())
    return float(group.mean())


def build_frames(
    long_df: pd.DataFrame,
    metrics_cfg: dict,
    resample: str = "2min",
    max_gap_fill: int = 3,
) -> dict[str, pd.DataFrame]:
    if long_df.empty:
        return {}

    per_item = (
        long_df.set_index("ts")
        .groupby(["device", "metric", "itemid"])["value"]
        .resample(resample)
        .mean()
    )
    per_item = per_item.groupby(level=["device", "metric", "itemid"]).ffill(limit=max_gap_fill)
    per_item = per_item.reset_index()

    frames: dict[str, pd.DataFrame] = {}
    for device, dev_df in per_item.groupby("device"):
        cols = {}
        for metric, m_df in dev_df.groupby("metric"):
            how = metrics_cfg.get(metric, {}).get("agg", "mean")
            cols[metric] = m_df.groupby("ts")["value"].apply(lambda s, h=how: _aggregate(s, h))
        wide = pd.DataFrame(cols).sort_index()
        wide = wide.asfreq(resample)
        frames[str(device)] = wide
    return frames


def add_time_features(df: pd.DataFrame, tz: str = "America/Sao_Paulo") -> pd.DataFrame:
    out = df.copy()
    local = out.index.tz_convert(tz) if out.index.tz is not None else out.index
    hours = local.hour + local.minute / 60.0
    out["hour_sin"] = np.sin(2 * np.pi * hours / 24.0)
    out["hour_cos"] = np.cos(2 * np.pi * hours / 24.0)
    out["weekend"] = (local.dayofweek >= 5).astype(float)
    return out


def metric_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in TIME_FEATURES]
