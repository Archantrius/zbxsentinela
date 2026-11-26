import pandas as pd
import yaml

from zbxsentinela import simulator, zabbix_sim
from zbxsentinela.cli import main
from zbxsentinela.config import DEFAULT_METRICS

from .conftest import TOKEN


def test_values_use_zabbix_units_and_port_items():
    end = pd.Timestamp("2026-11-23T12:00Z")
    frames = simulator.normal_traffic(end - pd.Timedelta("10min"), end, "2min", 1)
    frames = simulator.inject(frames, [simulator.Fault("X", "upstream_down", ["SW-ACC-02"], end - pd.Timedelta("4min"),
                                                       end, "")])
    vals = zabbix_sim.frames_to_values(frames, DEFAULT_METRICS)
    by = {(v.host, v.key, v.clock): v.value for v in vals}
    t0 = int((end - pd.Timedelta("10min")).timestamp())
    assert 0.0003 < by[("SRV-DNS-01", "icmppingsec", t0)] < 0.002
    assert by[("SW-CORE-01", "net.if.in[sim0]", t0)] > 1e6
    ports = [by[("SW-ACC-02", f"net.if.status[sim.{i}]", t0)] for i in range(1, 17)]
    assert set(ports) <= {1, 2} and ports == sorted(ports, reverse=True)
    assert ("SRV-DNS-01", "net.if.status[sim.1]", t0) not in by
    t_down = int((end - pd.Timedelta("2min")).timestamp())
    assert by[("SW-ACC-02", "icmppingloss", t_down)] == 100.0
    assert ("SW-ACC-02", "system.cpu.util", t_down) not in by


def test_sim_template_keys_match_collector_patterns():
    import re

    doc = yaml.safe_load(zabbix_sim.template_yaml())
    keys = [i["key"] for i in doc["zabbix_export"]["templates"][0]["items"]]
    for metric, key in zabbix_sim.SIM_KEYS.items():
        pats = DEFAULT_METRICS[metric]["keys"]
        rx = [re.compile(re.escape(p).replace(r"\*", ".*")) for p in pats]
        exc = [re.compile(re.escape(p).replace(r"\*", ".*")) for p in DEFAULT_METRICS[metric].get("exclude", [])]
        assert any(r.fullmatch(key) for r in rx) and not any(r.fullmatch(key) for r in exc), metric
    assert "net.if.status[sim.16]" in keys


def test_sim_zabbix_command(fake_zabbix, fake_trapper, settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ZABBIX_URL", fake_zabbix.url)
    monkeypatch.setenv("ZABBIX_API_TOKEN", TOKEN)
    monkeypatch.setenv("ZABBIX_SENDER_PORT", str(fake_trapper["port"]))
    monkeypatch.setenv("ZABBIX_SENDER_SERVER", "127.0.0.1")
    main(["sim-zabbix", "--days", "0.05"])
    out = capsys.readouterr().out
    assert "13 hosts simulados prontos" in out and "Histórico enviado" in out and "0 rejeitados" in out
    assert len(fake_zabbix.created) == 10
    assert all(len(c["templates"]) == 1 for c in fake_zabbix.created)
    hosts = {d["host"] for d in fake_trapper["received"]}
    assert len(hosts) == 13
    clocks = {d["clock"] for d in fake_trapper["received"]}
    assert len(clocks) >= 30
    main(["sim-zabbix", "--remove"])
    assert len(fake_zabbix.deleted) == 10
