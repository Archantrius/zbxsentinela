from __future__ import annotations

import json
import logging
import re
import socket
import struct
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)

HEADER = b"ZBXD\x01"


@dataclass
class SenderValue:
    host: str
    key: str
    value: str | float | int
    clock: int | None = None


@dataclass
class SenderResult:
    processed: int
    failed: int
    total: int
    raw: str

    @property
    def ok(self) -> bool:
        return self.failed == 0


def build_packet(values: list[SenderValue]) -> bytes:
    data = []
    now = int(time.time())
    for v in values:
        data.append(
            {
                "host": v.host,
                "key": v.key,
                "value": str(v.value),
                "clock": int(v.clock or now),
            }
        )
    body = json.dumps({"request": "sender data", "data": data, "clock": now}).encode("utf-8")
    # cabeçalho: ZBXD + flags + tamanho (uint32 LE) + reservado
    return HEADER + struct.pack("<II", len(body), 0) + body


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Conexão encerrada pelo servidor Zabbix")
        buf += chunk
    return buf


def parse_response(raw: bytes) -> SenderResult:
    if not raw.startswith(b"ZBXD"):
        raise ValueError("Resposta inválida do servidor Zabbix")
    length = struct.unpack("<I", raw[5:9])[0]
    body = json.loads(raw[13 : 13 + length].decode("utf-8"))
    info = body.get("info", "")
    nums = dict(re.findall(r"(processed|failed|total):\s*(\d+)", info))
    return SenderResult(
        processed=int(nums.get("processed", 0)),
        failed=int(nums.get("failed", 0)),
        total=int(nums.get("total", 0)),
        raw=info,
    )


class ZabbixSender:
    def __init__(self, server: str = "localhost", port: int = 10051, timeout: float = 10.0):
        self.server = server
        self.port = port
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings) -> "ZabbixSender":
        s = settings["zabbix"]["sender"]
        return cls(server=s["server"], port=int(s["port"]))

    def send(self, values: list[SenderValue], batch: int = 250) -> SenderResult:
        total = SenderResult(0, 0, 0, "")
        for i in range(0, len(values), batch):
            res = self._send_batch(values[i : i + batch])
            total = SenderResult(
                total.processed + res.processed,
                total.failed + res.failed,
                total.total + res.total,
                res.raw,
            )
        if total.failed:
            log.warning(
                "Zabbix rejeitou %d de %d valores (o template 'ZbxSentinela' está vinculado aos hosts?)",
                total.failed,
                total.total,
            )
        return total

    def _send_batch(self, values: list[SenderValue]) -> SenderResult:
        packet = build_packet(values)
        with socket.create_connection((self.server, self.port), timeout=self.timeout) as sock:
            sock.sendall(packet)
            header = _recv_exact(sock, 13)
            length = struct.unpack("<I", header[5:9])[0]
            body = _recv_exact(sock, length)
        return parse_response(header + body)
