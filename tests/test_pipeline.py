import time

import pandas as pd

from zbxsentinela.collector import ZabbixCollector
from zbxsentinela.pipeline import KEY_FLAG, KEY_INCIDENT, KEY_ROOT, KEY_SCORE, ZbxSentinela
from zbxsentinela.storage import Storage
from zbxsentinela.zabbix_api import ZabbixAPI
from zbxsentinela.zabbix_sender import ZabbixSender

from .conftest import TOKEN


def _sentinela(settings, fake_zabbix, fake_trapper):
    api = ZabbixAPI(fake_zabbix.url, api_token=TOKEN)
    return ZbxSentinela(settings, collector=ZabbixCollector(api, settings),
                       sender=ZabbixSender("127.0.0.1", fake_trapper["port"]))


def test_normal_cycle_sends_scores_without_alerts(settings, fake_zabbix, fake_trapper):
    sentinela = _sentinela(settings, fake_zabbix, fake_trapper)
    assert sentinela.train(days=0.5) == 3
    res = sentinela.cycle()
    assert res.points > 0 and res.alerts == 0 and res.incidents == []
    sent = fake_trapper["received"]
    assert {d["host"] for d in sent if d["key"] == KEY_SCORE} == {"SW-DIST-01", "SW-ACC-01", "SW-ACC-02"}
    assert all(d["value"] == "0" for d in sent if d["key"] == KEY_FLAG)
    assert all(d["value"] == "0" for d in sent if d["key"] == KEY_ROOT)


def test_full_cycle_detects_outage_and_reports_to_zabbix(settings, fake_zabbix, fake_trapper):
    sentinela = _sentinela(settings, fake_zabbix, fake_trapper)
    assert sentinela.train(days=0.5) == 3

    fake_zabbix.anomaly_from = int(time.time()) - 600
    fake_zabbix.down_hosts = {"SW-DIST-01", "SW-ACC-01", "SW-ACC-02"}
    res = sentinela.cycle()
    assert res.alerts > 0
    open_inc = [i for i in res.incidents if i.status == "aberto"]
    assert len(open_inc) == 1
    inc = open_inc[0]
    assert inc.root_candidate == "SW-DIST-01"
    assert set(inc.devices) == {"SW-DIST-01", "SW-ACC-01", "SW-ACC-02"}
    assert any(e["kind"] == "zabbix_problem" for e in inc.events)

    sent = fake_trapper["received"]
    roots = {d["host"]: d["value"] for d in sent if d["key"] == KEY_ROOT}
    assert roots == {"SW-DIST-01": "1", "SW-ACC-01": "0", "SW-ACC-02": "0"}
    text = [d["value"] for d in sent if d["key"] == KEY_INCIDENT]
    assert text and text[0].startswith(f"[{inc.id}]") and "SW-DIST-01" in text[0]
    assert any(d["value"] == "1" for d in sent if d["key"] == KEY_FLAG)

    n_scores_before = sum(1 for d in sent if d["key"] == KEY_SCORE)
    fake_trapper["received"].clear()
    sentinela.cycle()
    assert sum(1 for d in fake_trapper["received"] if d["key"] == KEY_SCORE) < n_scores_before

    st = Storage.from_settings(settings)
    assert len(st.incidents(hours=1)) == 1
    assert st.incident(inc.id)["root_candidate"] == "SW-DIST-01"
    devs = {d["device"]: d for d in st.devices()}
    assert devs["SW-DIST-01"]["alert"] and devs["SW-DIST-01"]["open_incidents"] == 1


def test_cpu_anomaly_on_single_switch(settings, fake_zabbix, fake_trapper):
    sentinela = _sentinela(settings, fake_zabbix, fake_trapper)
    sentinela.train(days=0.5)
    fake_zabbix.anomaly_from = int(time.time()) - 900
    fake_zabbix.anomaly_hosts = {"SW-ACC-02"}
    res = sentinela.cycle()
    [inc] = [i for i in res.incidents if i.status == "aberto"]
    assert inc.devices == ["SW-ACC-02"]
    assert "CPU" in inc.diagnosis and "Latência" in inc.diagnosis
    alerts = Storage.from_settings(settings).anomalies(hours=1)
    assert {a["device"] for a in alerts} == {"SW-ACC-02"}


def test_demo_dataset_end_to_end(settings):
    from zbxsentinela import simulator
    from zbxsentinela.correlation import Correlator, Topology

    settings.raw["features"]["resample"] = "2min"
    train, test, faults = simulator.dataset(7, 2, end=pd.Timestamp("2026-11-23T12:00Z"), seed=11)
    sentinela = ZbxSentinela(settings)
    sentinela.topology = Topology(simulator.TOPOLOGY)
    sentinela.correlator = Correlator(sentinela.topology)
    sentinela.train_frames(train)
    end = pd.Timestamp("2026-11-23T12:00Z")
    res, _ = sentinela.process_frames(test, now=end, horizon=pd.Timedelta(days=3))
    roots = {i.root_candidate for i in res.incidents}
    assert "SW-DIST-01" in roots
    assert len(res.incidents) <= len(faults) + 2


def test_evaluate_lab_with_ground_truth(settings, fake_zabbix, tmp_path, monkeypatch, capsys):
    import yaml

    from zbxsentinela.cli import main

    now = int(time.time())
    fake_zabbix.anomaly_from = now - 3600
    fake_zabbix.anomaly_hosts = {"SW-ACC-02"}
    start = pd.Timestamp(now - 3600, unit="s", tz="UTC")
    truth = tmp_path / "gt.csv"
    truth.write_text("name,kind,devices,start,end,description\n"
                     f"L1,cpu,SW-ACC-02,{start:%Y-%m-%dT%H:%M:%SZ},{pd.Timestamp.now(tz='UTC'):%Y-%m-%dT%H:%M:%SZ},teste\n")
    cfg = tmp_path / "cfg.yaml"
    raw = dict(settings.raw)
    raw["zabbix"] = {**raw["zabbix"], "url": fake_zabbix.url, "api_token": TOKEN}
    cfg.write_text(yaml.safe_dump(raw, allow_unicode=True))
    monkeypatch.chdir(tmp_path)
    main(["-c", str(cfg), "evaluate-lab", "--truth", str(truth), "--train-days", "0.4", "--margin-hours", "0.5"])
    out = capsys.readouterr().out
    line = next(ln for ln in out.splitlines() if ln.startswith("ZbxSentinela"))
    assert "100.0%" in line
