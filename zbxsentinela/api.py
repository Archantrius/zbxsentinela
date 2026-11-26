from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from . import __version__
from .config import Settings, load_settings
from .correlation import Topology
from .storage import Storage

log = logging.getLogger(__name__)
STATIC = Path(__file__).parent / "static"


def create_app(settings: Settings | None = None, worker: bool = False) -> FastAPI:
    settings = settings or load_settings()
    storage = Storage.from_settings(settings)
    topo_path = settings.path("correlation", "topology_file")
    app = FastAPI(title="ZbxSentinela", version=__version__,
                  description="Detecção de anomalias e correlação de incidentes sobre o Zabbix")
    state: dict = {"worker": None, "last_cycle": None, "last_error": None}

    def sentinela():
        from .collector import ZabbixCollector
        from .pipeline import ZbxSentinela
        from .zabbix_api import ZabbixAPI
        from .zabbix_sender import ZabbixSender

        api = ZabbixAPI.from_settings(settings)
        sender = ZabbixSender.from_settings(settings) if settings["zabbix"]["sender"]["enabled"] else None
        return ZbxSentinela(settings, storage=storage, collector=ZabbixCollector(api, settings), sender=sender)

    if worker:
        def loop():
            delay = 15
            while True:
                try:
                    sentinela().run_forever()
                except Exception as exc:
                    state["last_error"] = str(exc)
                    log.exception("Worker interrompido; nova tentativa em %ss", delay)
                    time.sleep(delay)
                    delay = min(delay * 2, 300)

        t = threading.Thread(target=loop, name="zbxsentinela-worker", daemon=True)
        t.start()
        state["worker"] = t

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/health")
    def health():
        return {
            "status": "ok",
            "version": __version__,
            "storage": storage.kind,
            "worker": bool(state["worker"] and state["worker"].is_alive()),
            "last_train": storage.get_state("last_train"),
            "last_error": state["last_error"],
        }

    @app.get("/api/summary")
    def summary():
        devices = storage.devices()
        incidents = storage.incidents(hours=24)
        return {
            "devices": len(devices),
            "devices_alert": sum(1 for d in devices if d["alert"]),
            "alerts_24h": sum(d["alerts_24h"] for d in devices),
            "incidents_24h": len(incidents),
            "incidents_open": sum(1 for i in incidents if i["status"] == "aberto"),
            "last_update": max((d["last_ts"] for d in devices), default=None),
            "last_train": storage.get_state("last_train"),
        }

    @app.get("/api/devices")
    def devices():
        return storage.devices()

    @app.get("/api/devices/{device}/series")
    def series(device: str, hours: float = Query(6, gt=0, le=24 * 30)):
        return storage.series(device, hours)

    @app.get("/api/anomalies")
    def anomalies(hours: float = Query(24, gt=0), device: str | None = None):
        return storage.anomalies(hours, device)

    @app.get("/api/incidents")
    def incidents(hours: float = Query(24, gt=0), status: str | None = None):
        return storage.incidents(hours, status)

    @app.get("/api/incidents/{iid}")
    def incident(iid: str):
        inc = storage.incident(iid)
        if not inc:
            raise HTTPException(404, "Incidente não encontrado")
        return inc

    @app.get("/api/topology")
    def topology():
        topo = Topology.load(topo_path)
        status = {d["device"]: d for d in storage.devices()}
        nodes = []
        for name, meta in topo.devices.items():
            st = status.get(name, {})
            nodes.append({
                "id": name,
                "role": (meta or {}).get("role"),
                "vendor": (meta or {}).get("vendor"),
                "parent": topo.parent.get(name),
                "depth": topo.depth(name) if name in topo.parent else None,
                "ring": topo.ring_of(name),
                "alert": st.get("alert", False),
                "score": st.get("score"),
                "monitored": name in status,
            })
        links = [{"a": a, "b": b} for a in topo.adj for b in topo.adj[a] if a < b]
        return {"nodes": nodes, "links": links, "rings": topo.rings}

    @app.post("/api/cycle")
    def run_cycle():
        """Executa um ciclo de detecção imediatamente (requer acesso ao Zabbix)."""
        try:
            res = sentinela().cycle()
        except Exception as exc:
            raise HTTPException(502, f"Falha ao executar ciclo: {exc}") from exc
        return {"summary": res.summary(), "incidents": [i.id for i in res.incidents]}

    return app
