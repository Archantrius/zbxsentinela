from __future__ import annotations

import json
import math
import socket
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from zbxsentinela.config import load_settings

TOKEN = "tok-123"

HOSTS = [
    {"hostid": "10", "host": "SW-DIST-01", "name": "SW-DIST-01", "status": "0"},
    {"hostid": "11", "host": "SW-ACC-01", "name": "SW-ACC-01", "status": "0"},
    {"hostid": "12", "host": "SW-ACC-02", "name": "SW-ACC-02", "status": "0"},
]

LINUX_HOST = {"hostid": "13", "host": "Zabbix server", "name": "Zabbix server", "status": "0"}

ITEMS = {}
for h in HOSTS:
    base = int(h["hostid"]) * 100
    ITEMS[str(base + 1)] = (h["hostid"], "system.cpu.util[hwCpuDevDuty.0]", "0")
    ITEMS[str(base + 2)] = (h["hostid"], "icmppingsec", "0")
    ITEMS[str(base + 3)] = (h["hostid"], "icmppingloss", "0")
    ITEMS[str(base + 4)] = (h["hostid"], "net.if.status[ifOperStatus.1]", "3")
    ITEMS[str(base + 5)] = (h["hostid"], "net.if.status[ifOperStatus.2]", "3")
    ITEMS[str(base + 6)] = (h["hostid"], "net.if.in[ifHCInOctets.1]", "3")
    ITEMS[str(base + 7)] = (h["hostid"], "system.uptime", "3")
for i, k in enumerate(["system.cpu.util", "system.cpu.util[,idle]", "system.cpu.util[,user]",
                       "system.cpu.util[,iowait]", 'net.if.in["eth0"]', 'net.if.in["eth0",errors]',
                       'net.if.out["eth0"]', 'net.if.out["eth0",dropped]', "vm.memory.utilization"]):
    ITEMS[str(1300 + i)] = ("13", k, "0" if "cpu" in k or "memory" in k else "3")


def _match(key: str, pattern: str) -> bool:
    """Curinga '*' como na busca da API do Zabbix (searchWildcardsEnabled)."""
    import re

    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), key) is not None


class FakeZabbix:
    """Estado do Zabbix falso. ``anomaly_from`` liga uma falha nos dados."""

    def __init__(self, version: str = "7.0.5"):
        self.version = version
        self.calls: list[dict] = []
        self.anomaly_from: int | None = None
        self.anomaly_hosts: set[str] = set()
        self.down_hosts: set[str] = set()
        self.groups = {"5": ("ZbxSentinela", {"10", "11", "12"}), "6": ("Switches Campus", {"10", "11"}),
                       "7": ("Zabbix servers", {"13"})}

    def value(self, itemid: str, clock: int) -> float:
        hostid, key, _ = ITEMS[itemid]
        host = next(h["host"] for h in HOSTS + [LINUX_HOST] if h["hostid"] == hostid)
        hour = (clock % 86400) / 3600
        load = 0.3 + 0.7 * math.exp(-0.5 * ((hour - 14) / 3) ** 2)
        wobble = math.sin(clock / 97.0) * 0.5 + math.sin(clock / 311.0) * 0.3
        bad = self.anomaly_from is not None and clock >= self.anomaly_from
        down = bad and host in self.down_hosts
        anomalous = bad and host in self.anomaly_hosts
        if key.startswith("system.cpu"):
            return 85.0 + wobble if anomalous else 15 + 10 * load + wobble * 2
        if key == "icmppingsec":
            if down:
                return 0.0
            return (0.040 if anomalous else 0.0015 + 0.0005 * load) + abs(wobble) * 0.0002
        if key == "icmppingloss":
            return 100.0 if down else (30.0 if anomalous else 0.0)
        if key.startswith("net.if.status"):
            return 2 if key.endswith("2]") else 1
        if key.startswith("net.if.in"):
            return (200e6 * load) * (1 + wobble * 0.05)
        return 1.0

    def handle(self, payload: dict, headers) -> dict:
        m, p = payload["method"], payload["params"]
        self.calls.append({"method": m, "auth_header": headers.get("Authorization"), "auth": payload.get("auth")})
        if m == "apiinfo.version":
            assert headers.get("Authorization") is None and "auth" not in payload
            return self.version
        authed = headers.get("Authorization") == f"Bearer {TOKEN}" or payload.get("auth") == TOKEN
        if m == "user.login":
            return TOKEN
        if not authed:
            return {"__error__": {"code": -32602, "message": "Invalid params.", "data": "Not authorized."}}
        if m == "hostgroup.get":
            groups = [{"groupid": gid, "name": name, "hosts": str(len(hosts))}
                      for gid, (name, hosts) in self.groups.items()]
            names = (p.get("filter") or {}).get("name")
            return [g for g in groups if names is None or g["name"] in names]
        if m == "hostgroup.create":
            gid = str(100 + len(self.groups))
            self.groups[gid] = (p["name"], set())
            return {"groupids": [gid]}
        if m == "hostgroup.massadd":
            for g in p["groups"]:
                self.groups[g["groupid"]][1].update(h["hostid"] for h in p["hosts"])
            return {"groupids": [g["groupid"] for g in p["groups"]]}
        if m == "host.get":
            names = (p.get("filter") or {}).get("host")
            allowed = {"10", "11", "12"}
            if "groupids" in p:
                allowed = set().union(*(self.groups[g][1] for g in p["groupids"]))
            if "tags" in p:
                return [{"hostid": str(2001 + i), "host": c["host"]} for i, c in enumerate(getattr(self, "created", []))]
            return [h for h in HOSTS + [LINUX_HOST] if (names is None or h["host"] in names)
                    and (allowed is None or h["hostid"] in allowed)]
        if m == "item.get":
            pattern = (p.get("search") or {}).get("key_") or p["filter"].get("key_")
            out = []
            for iid, (hid, key, vt) in ITEMS.items():
                if hid in p["hostids"] and _match(key, pattern):
                    out.append({"itemid": iid, "hostid": hid, "key_": key, "name": key, "value_type": vt,
                                "units": "", "delay": "1m"})
            return out
        if m == "history.get":
            out = []
            for iid in p["itemids"]:
                if ITEMS[iid][2] != str(p["history"]):
                    continue
                start = p["time_from"] - p["time_from"] % 60
                for clock in range(start, p["time_till"] + 1, 60):
                    if clock < p["time_from"]:
                        continue
                    host = next(h["host"] for h in HOSTS + [LINUX_HOST] if h["hostid"] == ITEMS[iid][0])
                    snmp = not ITEMS[iid][1].startswith("icmp")
                    if snmp and host in self.down_hosts and self.anomaly_from and clock >= self.anomaly_from:
                        continue
                    out.append({"itemid": iid, "clock": str(clock), "value": str(self.value(iid, clock))})
            return out
        if m == "event.get":
            if self.anomaly_from:
                return [{"eventid": "1", "clock": str(self.anomaly_from + 120), "name": "Unavailable by ICMP ping",
                         "severity": "4", "r_eventid": "0", "value": "1", "hosts": [{"host": h}]}
                        for h in sorted(self.down_hosts)]
            return []
        if m == "template.massadd" and "hosts" in p:
            return {"__error__": {"code": -32602, "message": "Invalid params.",
                                  "data": 'Invalid parameter "/": unexpected parameter "hosts".'}}
        if m == "host.massadd":
            assert p["hosts"] and p["templates"]
            self.linked = [h["hostid"] for h in p["hosts"]]
            return {"hostids": self.linked}
        if m == "configuration.import":
            self.imported = getattr(self, "imported", []) + [p["source"]]
            return True
        if m == "host.create":
            self.created = getattr(self, "created", []) + [p]
            return {"hostids": [str(2000 + len(self.created))]}
        if m == "host.delete":
            self.deleted = p
            return {"hostids": p}
        if m == "template.get":
            return [{"templateid": "900"}]
        if m == "user.logout":
            return True
        raise AssertionError(f"método inesperado {m}")


@pytest.fixture
def fake_zabbix():
    state = FakeZabbix()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            result = state.handle(body, self.headers)
            if isinstance(result, dict) and "__error__" in result:
                resp = {"jsonrpc": "2.0", "error": result["__error__"], "id": body["id"]}
            else:
                resp = {"jsonrpc": "2.0", "result": result, "id": body["id"]}
            data = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{srv.server_address[1]}/api_jsonrpc.php"
    yield state
    srv.shutdown()


@pytest.fixture
def fake_trapper():
    received: list[dict] = []
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    stop = threading.Event()

    def serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            with conn:
                hdr = b""
                while len(hdr) < 13:
                    hdr += conn.recv(13 - len(hdr))
                assert hdr[:5] == b"ZBXD\x01"
                n = struct.unpack("<I", hdr[5:9])[0]
                body = b""
                while len(body) < n:
                    body += conn.recv(n - len(body))
                req = json.loads(body)
                assert req["request"] == "sender data"
                received.extend(req["data"])
                ok = sum(1 for d in req["data"] if d["key"] != "chave.inexistente")
                info = f"processed: {ok}; failed: {len(req['data']) - ok}; total: {len(req['data'])}; seconds spent: 0.0001"
                out = json.dumps({"response": "success", "info": info}).encode()
                conn.sendall(b"ZBXD\x01" + struct.pack("<II", len(out), 0) + out)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield {"port": sock.getsockname()[1], "received": received}
    stop.set()
    t.join(1)
    sock.close()


@pytest.fixture
def settings(tmp_path):
    s = load_settings(Path(__file__).resolve().parent.parent / "config" / "config.yaml")
    s.base_dir = tmp_path
    s.raw["storage"]["url"] = f"sqlite:///{tmp_path}/sentinela.db"
    s.raw["detector"]["models_dir"] = str(tmp_path / "models")
    s.raw["features"]["resample"] = "1min"
    s.raw["detector"]["min_train_samples"] = 100
    s.raw["correlation"]["topology_file"] = str(tmp_path / "topology.yaml")
    (tmp_path / "topology.yaml").write_text(
        "roots: [SW-DIST-01]\nlinks:\n  - [SW-DIST-01, SW-ACC-01]\n  - [SW-DIST-01, SW-ACC-02]\n", encoding="utf-8")
    return s
