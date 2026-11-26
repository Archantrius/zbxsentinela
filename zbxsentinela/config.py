from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_METRICS: dict[str, dict[str, Any]] = {
    "cpu": {
        # ordem = prioridade; no agente Linux os itens [,idle], [,user]... são modos, não o total
        "keys": ["system.cpu.util", "system.cpu.util[*]"],
        "exclude": ["system.cpu.util[*,idle*", "system.cpu.util[*,guest*", "system.cpu.util[*,steal*",
                    "system.cpu.util[*,nice*", "system.cpu.util[*,user*", "system.cpu.util[*,system*",
                    "system.cpu.util[*,iowait*", "system.cpu.util[*,interrupt*", "system.cpu.util[*,softirq*"],
        "agg": "max",
        "unit": "%",
    },
    "memory": {
        "keys": ["vm.memory.util", "vm.memory.util[*]", "vm.memory.utilization"],
        "agg": "max",
        "unit": "%",
    },
    "latency": {
        "keys": ["icmppingsec", "icmppingsec[*]"],
        "agg": "mean",
        "scale": 1000.0,
        "unit": "ms",
    },
    "packet_loss": {
        "keys": ["icmppingloss", "icmppingloss[*]"],
        "agg": "max",
        "unit": "%",
    },
    "traffic_in": {
        "keys": ["net.if.in[*]"],
        "exclude": ["net.if.in[*,errors*", "net.if.in[*,dropped*", "net.if.in[*,packets*"],
        "agg": "sum",
        "scale": 1e-6,
        "unit": "Mbps",
    },
    "traffic_out": {
        "keys": ["net.if.out[*]"],
        "exclude": ["net.if.out[*,errors*", "net.if.out[*,dropped*", "net.if.out[*,packets*"],
        "agg": "sum",
        "scale": 1e-6,
        "unit": "Mbps",
    },
    "interface_errors": {
        "keys": ["net.if.in.errors[*]", "net.if.out.errors[*]", "net.if.in[*,errors]", "net.if.out[*,errors]"],
        "agg": "sum",
        "unit": "err/s",
    },
    # ifOperStatus: 1 = up, 2 = down
    "ports_down": {
        "keys": ["net.if.status[*]"],
        "agg": "count_eq_2",
        "unit": "portas",
    },
}

DEFAULTS: dict[str, Any] = {
    "zabbix": {
        "url": "http://localhost:8080/api_jsonrpc.php",
        "api_token": "",
        "username": "",
        "password": "",
        "verify_tls": True,
        "timeout": 30,
        "host_groups": ["ZbxSentinela"],
        "hosts": [],
        "sender": {
            "enabled": True,
            "server": "localhost",
            "port": 10051,
        },
    },
    "metrics": DEFAULT_METRICS,
    "features": {
        "resample": "2min",
        "seasonal": True,
        "max_gap_fill": 3,
        "timezone": "America/Sao_Paulo",
    },
    "detector": {
        "contamination": 0.01,
        "n_estimators": 200,
        "random_state": 42,
        "min_train_samples": 200,
        "min_consecutive": 2,
        "zscore_threshold": 3.0,
        "z_guard": 8.0,
        "z_min_if": 2.5,
        "models_dir": "data/models",
    },
    "correlation": {
        "window_minutes": 10,
        "min_children": 2,
        "horizon_hours": 3,
        "topology_file": "config/topology.yaml",
    },
    "diagnosis": {
        "llm": {
            "enabled": False,
            "provider": "ollama",
            "url": "http://localhost:11434",
            "model": "llama3.1:8b",
            "timeout": 60,
        }
    },
    "storage": {
        "url": "sqlite:///data/zbxsentinela.db",
        "retention_days": 30,
    },
    "runtime": {
        "interval_seconds": 120,
        "lookback_minutes": 30,
        "train_days": 14,
        "retrain_hours": 24,
    },
    "api": {"host": "0.0.0.0", "port": 8000},
}

ENV_OVERRIDES = {
    "ZABBIX_URL": ("zabbix", "url"),
    "ZABBIX_API_TOKEN": ("zabbix", "api_token"),
    "ZABBIX_USER": ("zabbix", "username"),
    "ZABBIX_PASSWORD": ("zabbix", "password"),
    "ZABBIX_SENDER_SERVER": ("zabbix", "sender", "server"),
    "ZABBIX_SENDER_PORT": ("zabbix", "sender", "port"),
    "ZBXSENTINELA_DB_URL": ("storage", "url"),
    "ZBXSENTINELA_TOPOLOGY": ("correlation", "topology_file"),
    "ZBXSENTINELA_MODELS_DIR": ("detector", "models_dir"),
    "OLLAMA_URL": ("diagnosis", "llm", "url"),
    "OLLAMA_MODEL": ("diagnosis", "llm", "model"),
    "ZBXSENTINELA_LLM_ENABLED": ("diagnosis", "llm", "enabled"),
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k != "metrics":
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _coerce(value: str, current: Any) -> Any:
    if isinstance(current, bool):
        return value.strip().lower() in {"1", "true", "yes", "sim", "on"}
    if isinstance(current, int):
        return int(value)
    if isinstance(current, float):
        return float(value)
    return value


@dataclass
class Settings:
    raw: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULTS))
    base_dir: Path = field(default_factory=Path.cwd)

    def __getitem__(self, key: str) -> Any:
        return self.raw[key]

    def get(self, *path: str, default: Any = None) -> Any:
        node: Any = self.raw
        for p in path:
            if not isinstance(node, dict) or p not in node:
                return default
            node = node[p]
        return node

    def path(self, *keys: str) -> Path:
        p = Path(self.get(*keys))
        return p if p.is_absolute() else self.base_dir / p


def load_settings(path: str | os.PathLike | None = None) -> Settings:
    raw = copy.deepcopy(DEFAULTS)
    base_dir = Path.cwd()
    path = path or os.environ.get("ZBXSENTINELA_CONFIG")
    if not path and Path("config/config.yaml").exists():
        path = "config/config.yaml"
    if path:
        p = Path(path)
        with p.open(encoding="utf-8") as fh:
            raw = _deep_merge(raw, yaml.safe_load(fh) or {})
        base_dir = p.resolve().parent.parent if p.resolve().parent.name == "config" else p.resolve().parent

    if "ZABBIX_HOST_GROUPS" in os.environ:
        val = os.environ["ZABBIX_HOST_GROUPS"].strip()
        raw["zabbix"]["host_groups"] = [] if val in {"", "*"} else [g.strip() for g in val.split(",") if g.strip()]

    for env, keys in ENV_OVERRIDES.items():
        if env in os.environ:
            node = raw
            for k in keys[:-1]:
                node = node.setdefault(k, {})
            node[keys[-1]] = _coerce(os.environ[env], node.get(keys[-1], ""))

    return Settings(raw=raw, base_dir=base_dir)
