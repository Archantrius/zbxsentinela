import numpy as np
import pandas as pd
import yaml

from zbxsentinela import simulator
from zbxsentinela.baseline import ThresholdDetector
from zbxsentinela.correlation import Correlator, Topology, alerts_to_episodes
from zbxsentinela.detector import AnomalyDetector
from zbxsentinela.diagnosis import Diagnoser, fmt, rule_based
from zbxsentinela.evaluation import evaluate
from zbxsentinela.pipeline import KEY_DETAILS, KEY_FLAG, KEY_INCIDENT, KEY_ROOT, KEY_SCORE


def _frames(days=5, seed=3):
    end = pd.Timestamp("2026-11-20T12:00Z")
    return simulator.normal_traffic(end - pd.Timedelta(days=days), end, "2min", seed)


def test_detector_flags_cpu_spike_and_explains(settings):
    frames = {"SW-DIST-02": _frames()["SW-DIST-02"]}
    train = {k: v.iloc[:-200] for k, v in frames.items()}
    test = {k: v.iloc[-200:].copy() for k, v in frames.items()}
    test["SW-DIST-02"].iloc[100:115, test["SW-DIST-02"].columns.get_loc("cpu")] = 65.0

    det = AnomalyDetector(settings)
    det.fit(train)
    res = det.score(test)
    alerts = res[res["alert"]]
    assert len(alerts) >= 10
    assert alerts["ts"].min() <= test["SW-DIST-02"].index[102]
    top = alerts.iloc[0]["contributors"][0]
    assert top["metric"] == "cpu" and top["direction"] == "acima" and top["strong"]
    assert res[~res["ts"].isin(test["SW-DIST-02"].index[100:118])]["alert"].sum() <= 2


def test_model_persistence(settings):
    frames = {"SRV-DNS-01": _frames(3)["SRV-DNS-01"]}
    det = AnomalyDetector(settings)
    det.fit(frames)
    det.save()
    det2 = AnomalyDetector(settings)
    assert det2.load() == 1
    a = det.score(frames)["score"].to_numpy()
    b = det2.score(frames)["score"].to_numpy()
    assert np.allclose(a, b)


def test_unreachable_device_is_flagged_without_latency_noise(settings):
    frames = {"SW-ACC-02": _frames()["SW-ACC-02"]}
    train = {k: v.iloc[:-60] for k, v in frames.items()}
    test = {k: v.iloc[-60:].copy() for k, v in frames.items()}
    df = test["SW-ACC-02"]
    snmp = [c for c in df.columns if c not in ("latency", "packet_loss")]
    df.iloc[30:, [df.columns.get_loc(c) for c in snmp]] = np.nan
    df.iloc[30:, df.columns.get_loc("latency")] = 0.0
    df.iloc[30:, df.columns.get_loc("packet_loss")] = 100.0
    det = AnomalyDetector(settings)
    det.fit(train)
    res = det.score(test)
    row = res[res["alert"]].iloc[0]
    metrics = {c["metric"] for c in row["contributors"]}
    assert "packet_loss" in metrics and "latency" not in metrics
    assert any(c.get("missing") for c in row["contributors"])


def _topo():
    return Topology(simulator.TOPOLOGY)


def _ep(dev, start, minutes=6, contributors=None, unreachable=False, score=0.7):
    t = pd.Timestamp(start, tz="UTC")
    return {"kind": "anomaly", "device": dev, "start": t, "end": t + pd.Timedelta(minutes=minutes),
            "points": 3, "peak_score": score, "contributors": contributors or [], "unreachable": unreachable}


def _c(metric, direction="acima", z=10.0):
    return {"metric": metric, "label": metric, "value": 1.0, "baseline": 0.0, "typical_low": 0.0,
            "typical_high": 0.0, "unit": "", "z": z if direction == "acima" else -z, "direction": direction,
            "strong": True, "missing": False}


def test_topology_parents_and_rings():
    t = _topo()
    assert t.parent["SW-CORE-01"] == "RT-BORDA-01"
    assert t.parent["AP-BLOCO-A"] == "SW-ACC-01"
    assert t.ancestors("AP-BLOCO-A")[:2] == ["SW-ACC-01", "SW-DIST-01"]
    assert t.ring_of("SW-DIST-03") == "anel-mstp-campus"
    assert t.related("SW-DIST-02", "SW-DIST-04")
    assert not t.related("SRV-DNS-01", "SW-ACC-04")


def test_cascade_points_to_topmost_unreachable_device():
    corr = Correlator(_topo())
    evs = [_ep(d, "2026-11-20 10:00", unreachable=True, contributors=[_c("packet_loss")])
           for d in ["SW-DIST-01", "SW-ACC-01", "SW-ACC-02", "AP-BLOCO-A"]]
    [inc] = corr.correlate(evs, now=pd.Timestamp("2026-11-20 10:08", tz="UTC"))
    assert inc.root_candidate == "SW-DIST-01"
    assert inc.hypotheses[0].title.startswith("Perda de conectividade")
    assert inc.severity == "crítica" and inc.status == "aberto"


def test_common_upstream_without_own_anomaly():
    corr = Correlator(_topo())
    evs = [_ep("SW-ACC-01", "2026-11-20 10:00", contributors=[_c("latency")]),
           _ep("SW-ACC-02", "2026-11-20 10:03", contributors=[_c("latency")])]
    [inc] = corr.correlate(evs, now=pd.Timestamp("2026-11-21", tz="UTC"))
    assert inc.root_candidate == "SW-DIST-01"
    assert "montante" in inc.hypotheses[0].title and inc.status == "encerrado"


def test_mstp_ring_reconvergence_and_link_errors():
    corr = Correlator(_topo())
    evs = [_ep("SW-DIST-02", "2026-11-20 10:00", 4, [_c("ports_down"), _c("interface_errors"), _c("latency")]),
           _ep("SW-DIST-03", "2026-11-20 10:00", 4, [_c("ports_down"), _c("interface_errors")]),
           _ep("SW-DIST-04", "2026-11-20 10:01", 2, [_c("latency"), _c("packet_loss")])]
    [inc] = corr.correlate(evs)
    titles = [h.title for h in inc.hypotheses]
    assert titles[0].startswith("Possível reconvergência do MSTP")
    assert any("enlace SW-DIST-02 — SW-DIST-03" in t for t in titles)
    assert not any("montante" in t for t in titles)


def test_unrelated_events_become_separate_incidents():
    corr = Correlator(_topo())
    evs = [_ep("SRV-DNS-01", "2026-11-20 10:00", contributors=[_c("traffic_out")]),
           _ep("SW-ACC-04", "2026-11-20 10:02", contributors=[_c("cpu")]),
           _ep("SW-ACC-04", "2026-11-20 14:00", contributors=[_c("cpu")])]
    incs = corr.correlate(evs)
    assert len(incs) == 3
    assert len({i.id for i in incs}) == 3


def test_zabbix_problems_alone_do_not_open_incidents():
    corr = Correlator(_topo())
    ev = {"kind": "zabbix_problem", "device": "SW-ACC-01", "ts": pd.Timestamp("2026-11-20 10:00", tz="UTC"),
          "name": "Interface Gi0/1: Link down", "severity": 3}
    assert corr.correlate([ev]) == []


def test_rule_based_diagnosis_is_cautious(settings):
    corr = Correlator(_topo())
    [inc] = corr.correlate([_ep("SW-ACC-01", "2026-11-20 10:00",
                                contributors=[_c("cpu"), _c("traffic_in"), _c("packet_loss")])])
    text = rule_based(inc)
    assert "tempestade de broadcast" in text
    assert "não confirmam a causa raiz" in text
    assert "07:00" in text


def test_llm_failure_falls_back_to_rules(settings):
    settings.raw["diagnosis"]["llm"].update(enabled=True, url="http://127.0.0.1:9", timeout=1)
    corr = Correlator(_topo())
    [inc] = corr.correlate([_ep("SW-ACC-01", "2026-11-20 10:00", contributors=[_c("cpu")])])
    Diagnoser(settings).diagnose(inc)
    assert inc.diagnosis_source == "regras" and inc.diagnosis


def test_episodes_merge_consecutive_points():
    ts = pd.date_range("2026-11-20 10:00", periods=6, freq="2min", tz="UTC")
    df = pd.DataFrame({"ts": ts, "device": "X", "alert": [True, True, False, True, False, False],
                       "score": [0.6, 0.7, 0.5, 0.65, 0.5, 0.5], "contributors": [[]] * 6,
                       "values": [{"packet_loss": 0}] * 6})
    eps = alerts_to_episodes(df, pd.Timedelta("6min"))
    assert len(eps) == 1 and eps[0]["points"] == 3 and eps[0]["peak_score"] == 0.7


def test_threshold_baseline_matches_zabbix_defaults():
    idx = pd.date_range("2026-11-20", periods=10, freq="2min", tz="UTC")
    df = pd.DataFrame({"cpu": [50] * 3 + [95] * 7, "packet_loss": [0] * 10}, index=idx)
    res = ThresholdDetector().score_device("X", df)
    assert not res["alert"].iloc[:5].any()
    assert res["alert"].iloc[-1]


def test_evaluation_counts():
    f = simulator.Fault("F", "x", ["A"], pd.Timestamp("2026-11-20 10:00", tz="UTC"),
                        pd.Timestamp("2026-11-20 10:20", tz="UTC"), "")
    ts = pd.date_range("2026-11-20 09:00", periods=120, freq="1min", tz="UTC")
    alert = (ts >= pd.Timestamp("2026-11-20 10:03", tz="UTC")) & (ts <= pd.Timestamp("2026-11-20 10:10", tz="UTC"))
    alert |= ts == pd.Timestamp("2026-11-20 09:30", tz="UTC")
    r = evaluate("t", pd.DataFrame({"ts": ts, "device": "A", "alert": alert}), [f], "1min", 1)
    assert r.recall == 1 and r.false_positives == 1 and r.precision == 0.5 and r.per_fault["F"] == 3


def test_pt_br_number_format():
    assert fmt(1824.3, " Mbps") == "1.824 Mbps"
    assert fmt(0.5, "%") == "0,50%"


def test_template_contains_every_key_sent_by_pipeline():
    from pathlib import Path

    doc = yaml.safe_load((Path(__file__).parent.parent / "zabbix" / "template_zbxsentinela.yaml").read_text())
    keys = {i["key"] for i in doc["zabbix_export"]["templates"][0]["items"]}
    assert keys == {KEY_SCORE, KEY_FLAG, KEY_DETAILS, KEY_ROOT, KEY_INCIDENT}
    uuids = [doc["zabbix_export"]["template_groups"][0]["uuid"]]
    t = doc["zabbix_export"]["templates"][0]
    uuids += [t["uuid"]] + [i["uuid"] for i in t["items"]] + [v["uuid"] for v in t["valuemaps"]]
    uuids += [tr["uuid"] for i in t["items"] for tr in i.get("triggers", [])]
    uuids += [tr["uuid"] for tr in doc["zabbix_export"]["triggers"]]
    assert len(uuids) == len(set(uuids)) and all(len(u) == 32 for u in uuids)
    for tr in doc["zabbix_export"]["triggers"]:
        assert "/ZbxSentinela/" in tr["expression"]
