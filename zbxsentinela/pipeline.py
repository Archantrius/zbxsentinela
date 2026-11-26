from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import pandas as pd

from .correlation import Correlator, Incident, Topology, alerts_to_episodes
from .detector import AnomalyDetector
from .diagnosis import Diagnoser, describe_contributors
from .features import build_frames
from .storage import Storage, fingerprint, ts_str
from .zabbix_sender import SenderValue, ZabbixSender

log = logging.getLogger(__name__)

TEMPLATE_NAME = "ZbxSentinela"
KEY_SCORE = "zbxsentinela.anomaly.score"
KEY_FLAG = "zbxsentinela.anomaly.flag"
KEY_DETAILS = "zbxsentinela.anomaly.details"
KEY_ROOT = "zbxsentinela.incident.root"
KEY_INCIDENT = "zbxsentinela.incident.text"


@dataclass
class CycleResult:
    points: int
    alerts: int
    incidents: list[Incident]
    sent: int = 0

    def summary(self) -> str:
        open_ = sum(1 for i in self.incidents if i.status == "aberto")
        return (f"{self.points} pontos avaliados, {self.alerts} em alerta, "
                f"{len(self.incidents)} incidente(s) ({open_} aberto(s)), {self.sent} valores enviados ao Zabbix")


class ZbxSentinela:
    def __init__(self, settings, storage: Storage | None = None, collector=None, sender: ZabbixSender | None = None):
        self.settings = settings
        self.storage = storage or Storage.from_settings(settings)
        self.collector = collector
        self.sender = sender
        self.detector = AnomalyDetector(settings)
        self.detector.load()
        c = settings["correlation"]
        self.topology = Topology.load(settings.path("correlation", "topology_file"))
        self.correlator = Correlator(self.topology, c["window_minutes"], c["min_children"])
        self.diagnoser = Diagnoser(settings)
        self.resample = settings["features"]["resample"]
        self.horizon = pd.Timedelta(hours=float(c.get("horizon_hours", 3)))

    def frames_from_zabbix(self, time_from: int, time_till: int | None = None) -> dict[str, pd.DataFrame]:
        long_df = self.collector.fetch(time_from, time_till)
        f = self.settings["features"]
        return build_frames(long_df, self.settings["metrics"], f["resample"], f["max_gap_fill"])

    def train_frames(self, frames: dict[str, pd.DataFrame]) -> int:
        models = self.detector.fit(frames)
        self.detector.save()
        self.storage.save_models(models)
        self.storage.set_state("last_train", ts_str(pd.Timestamp.now(tz="UTC")))
        return len(models)

    def train(self, days: float | None = None) -> int:
        days = days or self.settings["runtime"]["train_days"]
        now = int(time.time())
        frames = self.frames_from_zabbix(now - int(days * 86400), now)
        return self.train_frames(frames)

    def process_frames(self, frames: dict[str, pd.DataFrame], now: pd.Timestamp | None = None,
                       zabbix_events: list[dict] | None = None,
                       horizon: pd.Timedelta | None = None) -> tuple[CycleResult, pd.DataFrame]:
        now = now or pd.Timestamp.now(tz="UTC")
        horizon = horizon or self.horizon
        scored = self.detector.score(frames)
        self.storage.save_scores(scored)

        recent = self.storage.load_scores(ts_str(now - horizon), ts_str(now))
        gap = pd.Timedelta(self.resample) * 3
        episodes = alerts_to_episodes(recent, gap) if not recent.empty else []
        incidents = self.correlator.correlate(episodes + list(zabbix_events or []), now=now)
        for inc in incidents:
            self._diagnose(inc)
        self.storage.save_incidents(incidents)
        self.storage.close_stale_incidents(ts_str(now - self.correlator.window))

        n_alerts = int(scored["alert"].sum()) if not scored.empty else 0
        return CycleResult(points=len(scored), alerts=n_alerts, incidents=incidents), scored

    def _diagnose(self, inc: Incident) -> None:
        llm_on = self.settings["diagnosis"]["llm"].get("enabled")
        if llm_on:
            prev = self.storage.incident_brief(inc.id)
            fp = fingerprint(inc.devices, inc.severity, [h.title for h in inc.hypotheses])
            if prev and prev["fingerprint"] == fp and prev["diagnosis_source"].startswith("llm"):
                inc.diagnosis, inc.diagnosis_source = prev["diagnosis"], prev["diagnosis_source"]
                return
        self.diagnoser.diagnose(inc)

    def publish(self, scored: pd.DataFrame, incidents: list[Incident]) -> int:
        if self.sender is None or scored.empty:
            return 0
        values: list[SenderValue] = []
        for device, df in scored.groupby("device"):
            last_sent = self.storage.get_state(f"last_sent:{device}")
            new = df[df["ts"] > pd.Timestamp(last_sent)] if last_sent else df
            for r in new.itertuples(index=False):
                clock = int(r.ts.timestamp())
                values.append(SenderValue(device, KEY_SCORE, round(float(r.score), 4), clock))
                values.append(SenderValue(device, KEY_FLAG, int(bool(r.alert)), clock))
                if r.alert:
                    values.append(SenderValue(device, KEY_DETAILS, describe_contributors(r.contributors), clock))
            if not new.empty:
                self.storage.set_state(f"last_sent:{device}", ts_str(new["ts"].max()))

        roots = {i.root_candidate: i for i in incidents if i.status == "aberto" and i.root_candidate}
        for device in scored["device"].unique():
            inc = roots.get(device)
            values.append(SenderValue(device, KEY_ROOT, 1 if inc else 0))
            if inc:
                values.append(SenderValue(device, KEY_INCIDENT, f"[{inc.id}] {inc.diagnosis}"))
        for device, inc in roots.items():
            if device not in set(scored["device"]):
                values.append(SenderValue(device, KEY_ROOT, 1))
                values.append(SenderValue(device, KEY_INCIDENT, f"[{inc.id}] {inc.diagnosis}"))

        try:
            res = self.sender.send(values)
            return res.processed
        except OSError as exc:
            log.error("Falha ao enviar resultados ao Zabbix: %s", exc)
            return 0

    def cycle(self) -> CycleResult:
        rt = self.settings["runtime"]
        now = pd.Timestamp.now(tz="UTC")
        k = self.settings["detector"]["min_consecutive"]
        lookback = pd.Timedelta(minutes=rt["lookback_minutes"]) + pd.Timedelta(self.resample) * (k + 1)
        frames = self.frames_from_zabbix(int((now - lookback).timestamp()), int(now.timestamp()))
        # o último intervalo ainda está recebendo dados
        complete_before = now.floor(self.resample)
        frames = {d: df[df.index < complete_before] for d, df in frames.items()}
        events = self.collector.fetch_events(int((now - self.horizon).timestamp()))
        result, scored = self.process_frames(frames, now=now, zabbix_events=events)
        result.sent = self.publish(scored, result.incidents)
        return result

    def run_forever(self) -> None:
        rt = self.settings["runtime"]
        interval = int(rt["interval_seconds"])
        retrain = pd.Timedelta(hours=float(rt["retrain_hours"]))
        last_prune = 0.0
        if not self.detector.models:
            log.info("Nenhum modelo encontrado — treinando com %s dias de histórico", rt["train_days"])
            self.train()
        while True:
            started = time.time()
            try:
                last_train = self.storage.get_state("last_train")
                age = pd.Timestamp.now(tz="UTC") - pd.Timestamp(last_train) if last_train else None
                missing = len(self.detector.models) < len(self.collector.hosts)
                if age is None or (retrain.total_seconds() > 0 and age > retrain) or (
                    missing and age > pd.Timedelta(hours=1)
                ):
                    log.info("Retreinando modelos")
                    self.train()
                    self.collector.refresh()
                res = self.cycle()
                log.info("Ciclo concluído: %s", res.summary())
                if started - last_prune > 86400:
                    self.storage.prune(int(self.settings["storage"]["retention_days"]))
                    last_prune = started
            except Exception:
                log.exception("Erro no ciclo de detecção")
            time.sleep(max(1.0, interval - (time.time() - started)))
