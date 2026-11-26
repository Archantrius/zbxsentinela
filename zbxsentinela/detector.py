from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .features import TIME_FEATURES, add_time_features

log = logging.getLogger(__name__)

SCALE_FLOOR = {
    "cpu": 3.0,
    "memory": 2.0,
    "latency": 1.0,
    "packet_loss": 1.0,
    "traffic_in": 2.0,
    "traffic_out": 2.0,
    "interface_errors": 0.1,
    "ports_down": 0.3,
}

LABELS_PT = {
    "cpu": "CPU",
    "memory": "Memória",
    "latency": "Latência",
    "packet_loss": "Perda de pacotes",
    "traffic_in": "Tráfego de entrada",
    "traffic_out": "Tráfego de saída",
    "interface_errors": "Erros de interface",
    "ports_down": "Portas em down",
}

UNITS = {
    "cpu": "%",
    "memory": "%",
    "latency": " ms",
    "packet_loss": "%",
    "traffic_in": " Mbps",
    "traffic_out": " Mbps",
    "interface_errors": " err/s",
    "ports_down": "",
}


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)


N_BUCKETS = 48


def time_buckets(index: pd.DatetimeIndex, tz: str, seasonal: bool) -> np.ndarray:
    if not seasonal:
        return np.zeros(len(index), dtype=int)
    local = index.tz_convert(tz) if index.tz is not None else index
    return (np.asarray(local.dayofweek >= 5, dtype=int) * 24 + np.asarray(local.hour)).astype(int)


@dataclass
class DeviceModel:
    device: str
    features: list[str]
    metrics: list[str]
    forest: IsolationForest
    median: dict[str, np.ndarray]
    scale: dict[str, np.ndarray]
    p05: dict[str, np.ndarray]
    p95: dict[str, np.ndarray]
    fill: dict[str, float]
    threshold: float
    n_samples: int
    trained_at: str
    seasonal: bool = True
    timezone: str = "America/Sao_Paulo"
    extra: dict = field(default_factory=dict)

    def buckets(self, index: pd.DatetimeIndex) -> np.ndarray:
        return time_buckets(index, self.timezone, self.seasonal)

    def _matrix(self, df: pd.DataFrame) -> pd.DataFrame:
        if self.seasonal:
            df = add_time_features(df, self.timezone)
        X = df.reindex(columns=self.features)
        return X.fillna(pd.Series(self.fill)).fillna(0.0)

    def zscores(self, df: pd.DataFrame) -> pd.DataFrame:
        b = self.buckets(df.index)
        z = pd.DataFrame(index=df.index)
        for m in self.metrics:
            if m in df.columns:
                z[m] = (df[m].to_numpy() - self.median[m][b]) / self.scale[m][b]
        return z

    def anomaly_score(self, df: pd.DataFrame) -> np.ndarray:
        """Score no intervalo (0, 1]: ~0,5 normal, perto de 1 muito anômalo."""
        return -self.forest.score_samples(self._matrix(df).to_numpy())

    def explain(self, row: pd.Series, z: pd.Series, bucket: int, z_threshold: float, top: int = 4) -> list[dict]:
        out = []
        unreachable = row.get("packet_loss", 0) >= 100
        for m in self.metrics:
            # icmppingsec vale 0 quando o host não responde
            if unreachable and m == "latency":
                continue
            val = row.get(m, np.nan)
            if pd.isna(val):
                out.append({"metric": m, "label": LABELS_PT.get(m, m), "missing": True, "z": None})
                continue
            zz = float(z.get(m, 0.0))
            out.append(
                {
                    "metric": m,
                    "label": LABELS_PT.get(m, m),
                    "value": round(float(val), 3),
                    "baseline": round(float(self.median[m][bucket]), 3),
                    "typical_low": round(float(self.p05[m][bucket]), 3),
                    "typical_high": round(float(self.p95[m][bucket]), 3),
                    "unit": UNITS.get(m, ""),
                    "z": round(zz, 2),
                    "direction": "acima" if zz > 0 else "abaixo",
                    "missing": False,
                }
            )
        present = [c for c in out if not c["missing"]]
        present.sort(key=lambda c: abs(c["z"]), reverse=True)
        strong = [c for c in present if abs(c["z"]) >= z_threshold]
        chosen = strong[:top] if strong else present[:2]
        for c in chosen:
            c["strong"] = abs(c["z"]) >= z_threshold
        missing = [c for c in out if c["missing"]]
        return chosen + missing


class AnomalyDetector:
    def __init__(self, settings):
        d = settings["detector"]
        f = settings["features"]
        self.contamination = float(d["contamination"])
        self.n_estimators = int(d["n_estimators"])
        self.random_state = int(d["random_state"])
        self.min_train_samples = int(d["min_train_samples"])
        self.min_consecutive = int(d["min_consecutive"])
        self.z_threshold = float(d["zscore_threshold"])
        self.z_guard = float(d.get("z_guard", 8.0))
        self.z_min_if = float(d.get("z_min_if", 2.5))
        self.seasonal = bool(f.get("seasonal", True))
        self.timezone = f.get("timezone", "America/Sao_Paulo")
        self.models_dir = settings.path("detector", "models_dir")
        self.models: dict[str, DeviceModel] = {}

    def fit_device(self, device: str, df: pd.DataFrame) -> DeviceModel | None:
        metrics = [c for c in df.columns if c not in TIME_FEATURES and df[c].notna().sum() > 0]
        clean = df[metrics].dropna(how="all")
        if len(clean) < self.min_train_samples:
            log.warning("%s: apenas %d amostras (mínimo %d) — modelo não treinado",
                        device, len(clean), self.min_train_samples)
            return None

        n_b = N_BUCKETS if self.seasonal else 1
        buckets = time_buckets(clean.index, self.timezone, self.seasonal)
        g_med = clean.median()
        g_mad = (clean - g_med).abs().median() * 1.4826
        grouped = clean.groupby(buckets)
        counts = grouped.size().reindex(range(n_b), fill_value=0)
        b_med = grouped.median().reindex(range(n_b))
        b_mad = grouped.apply(lambda g: (g - g.median()).abs().median()).reindex(range(n_b)) * 1.4826
        b_p05 = grouped.quantile(0.05).reindex(range(n_b))
        b_p95 = grouped.quantile(0.95).reindex(range(n_b))
        sparse = counts < 20

        median, scale, p05, p95 = {}, {}, {}, {}
        for m in metrics:
            floor = SCALE_FLOOR.get(m, 1.0)
            g_scale = max(float(g_mad[m]) if pd.notna(g_mad[m]) else 0.0, 0.05 * abs(float(g_med[m])), floor)
            med = b_med[m].where(~sparse, g_med[m]).fillna(g_med[m]).to_numpy(float)
            mad = b_mad[m].where(~sparse, g_mad[m]).fillna(g_mad[m]).fillna(0.0).to_numpy(float)
            median[m] = med
            scale[m] = np.maximum.reduce([mad, 0.05 * np.abs(med), np.full(n_b, floor), np.full(n_b, 0.5 * g_scale)])
            p05[m] = b_p05[m].where(~sparse, clean[m].quantile(0.05)).fillna(clean[m].quantile(0.05)).to_numpy(float)
            p95[m] = b_p95[m].where(~sparse, clean[m].quantile(0.95)).fillna(clean[m].quantile(0.95)).to_numpy(float)

        features = list(metrics) + (TIME_FEATURES if self.seasonal else [])
        model = DeviceModel(
            device=device,
            features=features,
            metrics=metrics,
            forest=IsolationForest(
                n_estimators=self.n_estimators,
                contamination=self.contamination,
                random_state=self.random_state,
                n_jobs=-1,
            ),
            median=median,
            scale=scale,
            p05=p05,
            p95=p95,
            fill={m: float(g_med[m]) for m in metrics},
            threshold=0.0,
            n_samples=len(clean),
            trained_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            seasonal=self.seasonal,
            timezone=self.timezone,
        )
        X = model._matrix(clean)
        model.forest.fit(X.to_numpy())
        model.threshold = float(-model.forest.offset_)
        self.models[device] = model
        log.info("%s: modelo treinado com %d amostras e %d métricas", device, len(clean), len(metrics))
        return model

    def fit(self, frames: dict[str, pd.DataFrame]) -> dict[str, DeviceModel]:
        for device, df in frames.items():
            self.fit_device(device, df)
        return self.models

    def score_device(self, device: str, df: pd.DataFrame) -> pd.DataFrame:
        model = self.models.get(device)
        if model is None or df.empty:
            return pd.DataFrame()
        df = df.dropna(how="all")
        if df.empty:
            return pd.DataFrame()
        score = model.anomaly_score(df)
        z = model.zscores(df)
        max_abs_z = z.abs().max(axis=1).fillna(0.0)

        res = pd.DataFrame(index=df.index)
        res["device"] = device
        res["score"] = score
        res["threshold"] = model.threshold
        res["if_flag"] = (score > model.threshold) & (max_abs_z >= self.z_min_if)
        # o IF não separa por variáveis constantes no treino (ex.: perda sempre 0)
        res["z_flag"] = max_abs_z >= self.z_guard
        res["raw_flag"] = res["if_flag"] | res["z_flag"]
        res["max_z"] = max_abs_z
        k = self.min_consecutive
        res["alert"] = res["raw_flag"].astype(int).rolling(k, min_periods=k).sum().eq(k)

        buckets = model.buckets(df.index)
        contributors, values = [], []
        for i, (ts, row) in enumerate(df.iterrows()):
            if res.at[ts, "raw_flag"]:
                contributors.append(model.explain(row, z.loc[ts], int(buckets[i]), self.z_threshold))
            else:
                contributors.append([])
            values.append({m: (None if pd.isna(row.get(m)) else round(float(row[m]), 3)) for m in model.metrics})
        res["contributors"] = contributors
        res["values"] = values
        return res

    def score(self, frames: dict[str, pd.DataFrame]) -> pd.DataFrame:
        parts = [self.score_device(d, df) for d, df in frames.items()]
        parts = [p for p in parts if not p.empty]
        if not parts:
            return pd.DataFrame()
        out = pd.concat(parts)
        out.index.name = "ts"
        return out.reset_index()

    def save(self) -> None:
        self.models_dir.mkdir(parents=True, exist_ok=True)
        for device, model in self.models.items():
            joblib.dump(model, self.models_dir / f"{_safe(device)}.joblib")

    def load(self) -> int:
        self.models = {}
        if self.models_dir.exists():
            for f in sorted(self.models_dir.glob("*.joblib")):
                model: DeviceModel = joblib.load(f)
                self.models[model.device] = model
        log.info("%d modelos carregados de %s", len(self.models), self.models_dir)
        return len(self.models)
