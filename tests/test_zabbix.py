import time

import pytest

from zbxsentinela.collector import ZabbixCollector
from zbxsentinela.features import build_frames
from zbxsentinela.zabbix_api import ZabbixAPI, ZabbixAPIError
from zbxsentinela.zabbix_sender import SenderValue, ZabbixSender, build_packet, parse_response

from .conftest import TOKEN


def test_token_goes_in_bearer_header_on_zabbix_7(fake_zabbix):
    api = ZabbixAPI(fake_zabbix.url, api_token=TOKEN)
    assert api.version == "7.0.5"
    api.hosts(groups=["ZbxSentinela"])
    authed = [c for c in fake_zabbix.calls if c["method"] != "apiinfo.version"]
    assert all(c["auth_header"] == f"Bearer {TOKEN}" and c["auth"] is None for c in authed)


def test_token_goes_in_auth_field_on_zabbix_6_0(fake_zabbix):
    fake_zabbix.version = "6.0.30"
    api = ZabbixAPI(fake_zabbix.url, api_token=TOKEN)
    api.hosts()
    last = fake_zabbix.calls[-1]
    assert last["auth"] == TOKEN and last["auth_header"] is None


def test_login_with_user_and_password(fake_zabbix):
    with ZabbixAPI(fake_zabbix.url, username="Admin", password="zabbix") as api:
        assert len(api.hosts()) == 3
    assert fake_zabbix.calls[-1]["method"] == "user.logout"


def test_wrong_token_raises(fake_zabbix):
    api = ZabbixAPI(fake_zabbix.url, api_token="errado")
    with pytest.raises(ZabbixAPIError, match="Not authorized"):
        api.hosts()


def test_collector_maps_heterogeneous_items_and_aggregates(fake_zabbix, settings):
    api = ZabbixAPI(fake_zabbix.url, api_token=TOKEN)
    col = ZabbixCollector(api, settings)
    metrics = {r.metric for r in col.items.values()}
    assert metrics == {"cpu", "latency", "packet_loss", "ports_down", "traffic_in"}
    assert not any(r.key == "system.uptime" for r in col.items.values())

    now = int(time.time())
    long_df = col.fetch(now - 3600, now)
    frames = build_frames(long_df, settings["metrics"], "1min")
    df = frames["SW-DIST-01"]
    assert set(df.columns) == {"cpu", "latency", "packet_loss", "ports_down", "traffic_in"}
    assert df["ports_down"].dropna().eq(1).all()
    assert 1.0 < df["latency"].median() < 3.0
    assert 50 < df["traffic_in"].median() < 250


def test_sender_packet_roundtrip(fake_trapper):
    pkt = build_packet([SenderValue("h", "zbxsentinela.anomaly.score", 0.7, 1700000000)])
    assert pkt[:5] == b"ZBXD\x01"
    sender = ZabbixSender("127.0.0.1", fake_trapper["port"])
    res = sender.send([SenderValue("SW-ACC-01", "zbxsentinela.anomaly.flag", 1),
                       SenderValue("SW-ACC-01", "chave.inexistente", 1)])
    assert (res.processed, res.failed, res.total) == (1, 1, 2)
    assert fake_trapper["received"][0] == {
        "host": "SW-ACC-01", "key": "zbxsentinela.anomaly.flag", "value": "1",
        "clock": fake_trapper["received"][0]["clock"]}


def test_parse_response():
    import json
    import struct

    body = json.dumps({"response": "success", "info": "processed: 5; failed: 0; total: 5; seconds spent: 0.0003"}).encode()
    res = parse_response(b"ZBXD\x01" + struct.pack("<II", len(body), 0) + body)
    assert res.ok and res.processed == 5


def test_setup_template(fake_zabbix):
    from pathlib import Path

    api = ZabbixAPI(fake_zabbix.url, api_token=TOKEN)
    api.import_template((Path(__file__).parent.parent / "zabbix" / "template_zbxsentinela.yaml").read_text())
    assert api.link_template("ZbxSentinela", ["10", "11"]) == 2
    assert fake_zabbix.linked == ["10", "11"]


def test_missing_group_lists_available_groups(fake_zabbix, settings, capsys, monkeypatch):
    from zbxsentinela.cli import main

    monkeypatch.setenv("ZABBIX_URL", fake_zabbix.url)
    monkeypatch.setenv("ZABBIX_API_TOKEN", TOKEN)
    monkeypatch.setenv("ZBXSENTINELA_DB_URL", settings["storage"]["url"])
    assert main(["-g", "Inexistente", "check"]) == 1
    err = capsys.readouterr().err
    assert "Inexistente" in err and "Switches Campus" in err and "--all-hosts" in err


def test_group_selection_options(fake_zabbix, settings, capsys, monkeypatch):
    from zbxsentinela.cli import main

    monkeypatch.setenv("ZABBIX_URL", fake_zabbix.url)
    monkeypatch.setenv("ZABBIX_API_TOKEN", TOKEN)
    monkeypatch.setenv("ZBXSENTINELA_DB_URL", settings["storage"]["url"])
    main(["-g", "Switches Campus", "check"])
    assert "Hosts nos grupos ['Switches Campus']: 2" in capsys.readouterr().out
    main(["--all-hosts", "check"])
    assert "Hosts nos grupos []: 3" in capsys.readouterr().out
    monkeypatch.setenv("ZABBIX_HOST_GROUPS", "Switches Campus, ZbxSentinela")
    main(["check"])
    assert ": 3" in capsys.readouterr().out
    main(["groups"])
    out = capsys.readouterr().out
    assert "Switches Campus  ← configurado" in out


def test_add_hosts_creates_group(fake_zabbix, settings, monkeypatch, capsys):
    from zbxsentinela.cli import main

    monkeypatch.setenv("ZABBIX_URL", fake_zabbix.url)
    monkeypatch.setenv("ZABBIX_API_TOKEN", TOKEN)
    main(["-g", "Lab ZbxSentinela", "add-hosts", "SW-ACC-01", "SW-ACC-02"])
    assert "2 host(s) adicionado(s) ao grupo 'Lab ZbxSentinela'" in capsys.readouterr().out
    assert ("Lab ZbxSentinela", {"11", "12"}) in fake_zabbix.groups.values()


def test_linux_agent_keys_use_total_cpu_and_skip_error_counters(fake_zabbix, settings):
    settings.raw["zabbix"]["host_groups"] = ["Zabbix servers"]
    col = ZabbixCollector(ZabbixAPI(fake_zabbix.url, api_token=TOKEN), settings)
    keys = {(r.metric, r.key) for r in col.items.values()}
    assert keys == {
        ("cpu", "system.cpu.util"),
        ("memory", "vm.memory.utilization"),
        ("traffic_in", 'net.if.in["eth0"]'),
        ("traffic_out", 'net.if.out["eth0"]'),
        ("interface_errors", 'net.if.in["eth0",errors]'),
    }
