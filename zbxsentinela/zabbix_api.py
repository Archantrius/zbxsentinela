from __future__ import annotations

import itertools
import logging
from typing import Any

import requests

log = logging.getLogger(__name__)


class ZabbixAPIError(RuntimeError):
    def __init__(self, method: str, error: dict[str, Any]):
        self.method = method
        self.code = error.get("code")
        self.data = error.get("data")
        super().__init__(f"{method}: {error.get('message')} — {error.get('data')}")


class HostGroupNotFound(ValueError):
    def __init__(self, missing: list[str], available: list[tuple[str, int]]):
        self.missing = missing
        self.available = available
        super().__init__(f"Grupo(s) de hosts não encontrado(s): {', '.join(missing)}")


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".")[:2] if x.isdigit())


class ZabbixAPI:
    def __init__(
        self,
        url: str,
        api_token: str = "",
        username: str = "",
        password: str = "",
        verify_tls: bool = True,
        timeout: int = 30,
        session: requests.Session | None = None,
    ):
        self.url = url
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.verify = verify_tls
        self.session.headers["Content-Type"] = "application/json-rpc"
        self._ids = itertools.count(1)
        self._auth: str | None = None
        self._auth_in_header = True
        self._logged_in = False

        self.version = self.call("apiinfo.version", {}, auth=False)
        # token via Bearer só a partir do 6.4; antes vai no campo auth
        self._auth_in_header = _version_tuple(self.version) >= (6, 4)

        if api_token:
            self._set_auth(api_token)
        elif username:
            key = "username" if _version_tuple(self.version) >= (5, 4) else "user"
            token = self.call("user.login", {key: username, "password": password}, auth=False)
            self._set_auth(token)
            self._logged_in = True
        else:
            raise ValueError("Informe zabbix.api_token ou zabbix.username/password")
        log.info("Conectado ao Zabbix %s em %s", self.version, url)

    @classmethod
    def from_settings(cls, settings) -> "ZabbixAPI":
        z = settings["zabbix"]
        return cls(
            url=z["url"],
            api_token=z.get("api_token", ""),
            username=z.get("username", ""),
            password=z.get("password", ""),
            verify_tls=z.get("verify_tls", True),
            timeout=z.get("timeout", 30),
        )

    def _set_auth(self, token: str) -> None:
        self._auth = token
        if self._auth_in_header:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def call(self, method: str, params: Any, auth: bool = True) -> Any:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": next(self._ids),
        }
        if auth and self._auth and not self._auth_in_header:
            payload["auth"] = self._auth
        # apiinfo.version e user.login recusam autenticação
        headers = None if auth else {"Authorization": None}
        resp = self.session.post(self.url, json=payload, timeout=self.timeout, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        if "error" in body:
            raise ZabbixAPIError(method, body["error"])
        return body["result"]

    def close(self) -> None:
        if self._logged_in:
            try:
                self.call("user.logout", [])
            except Exception:
                pass
            self._logged_in = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def hosts(self, groups: list[str] | None = None, names: list[str] | None = None) -> list[dict]:
        params: dict[str, Any] = {
            "output": ["hostid", "host", "name", "status"],
            "filter": {"status": "0"},
            "selectInterfaces": ["ip", "dns", "type"],
        }
        if groups:
            grp = self.call("hostgroup.get", {"output": ["groupid", "name"], "filter": {"name": groups}})
            missing = sorted(set(groups) - {g["name"] for g in grp})
            if missing:
                raise HostGroupNotFound(missing, self.host_groups())
            params["groupids"] = [g["groupid"] for g in grp]
        if names:
            params["filter"]["host"] = names
        return self.call("host.get", params)

    def host_groups(self) -> list[tuple[str, int]]:
        out = self.call("hostgroup.get", {"output": ["name"], "selectHosts": "count", "sortfield": "name"})
        return [(g["name"], int(g.get("hosts", 0))) for g in out]

    def create_host_group(self, name: str) -> str:
        return self.call("hostgroup.create", {"name": name})["groupids"][0]

    def add_hosts_to_group(self, group: str, hostnames: list[str]) -> int:
        grp = self.call("hostgroup.get", {"output": ["groupid"], "filter": {"name": [group]}})
        gid = grp[0]["groupid"] if grp else self.create_host_group(group)
        hosts = self.call("host.get", {"output": ["hostid", "host"], "filter": {"host": hostnames}})
        found = {h["host"] for h in hosts}
        if missing := sorted(set(hostnames) - found):
            raise ValueError(f"Hosts não encontrados no Zabbix: {', '.join(missing)}")
        self.call("hostgroup.massadd", {"groups": [{"groupid": gid}],
                                        "hosts": [{"hostid": h["hostid"]} for h in hosts]})
        return len(hosts)

    def items(self, hostids: list[str], key_pattern: str) -> list[dict]:
        params = {
            "output": ["itemid", "hostid", "key_", "name", "value_type", "units", "delay"],
            "hostids": hostids,
            "monitored": True,
            "filter": {"state": "0"},
        }
        if "*" in key_pattern:
            params["search"] = {"key_": key_pattern}
            params["searchWildcardsEnabled"] = True
        else:
            params["filter"]["key_"] = key_pattern
        return self.call("item.get", params)

    def history(
        self,
        itemids: list[str],
        value_type: int,
        time_from: int,
        time_till: int,
        chunk_seconds: int = 6 * 3600,
        limit: int = 100_000,
    ) -> list[dict]:
        out: list[dict] = []
        start = time_from
        while start < time_till:
            end = min(start + chunk_seconds, time_till)
            out.extend(
                self.call(
                    "history.get",
                    {
                        "output": ["itemid", "clock", "value"],
                        "history": value_type,
                        "itemids": itemids,
                        "time_from": start,
                        "time_till": end,
                        "sortfield": "clock",
                        "sortorder": "ASC",
                        "limit": limit,
                    },
                )
            )
            start = end + 1
        return out

    def problems(self, hostids: list[str], time_from: int) -> list[dict]:
        """Eventos de problema (inclui os já resolvidos) desde ``time_from``."""
        return self.call(
            "event.get",
            {
                "output": ["eventid", "clock", "name", "severity", "r_eventid", "value"],
                "hostids": hostids,
                "source": 0,
                "object": 0,
                "value": 1,
                "time_from": time_from,
                "selectHosts": ["host"],
                "sortfield": ["clock"],
                "sortorder": "ASC",
            },
        )

    def import_template(self, yaml_source: str) -> None:
        rules = {
            "template_groups": {"createMissing": True, "updateExisting": True},
            "templates": {"createMissing": True, "updateExisting": True},
            "items": {"createMissing": True, "updateExisting": True},
            "triggers": {"createMissing": True, "updateExisting": True},
            "valueMaps": {"createMissing": True, "updateExisting": True},
        }
        if _version_tuple(self.version) < (6, 2):
            rules["groups"] = rules.pop("template_groups")
        self.call("configuration.import", {"format": "yaml", "source": yaml_source, "rules": rules})

    def link_template(self, template_name: str, hostids: list[str]) -> int:
        tpl = self.call("template.get", {"output": ["templateid"], "filter": {"host": [template_name]}})
        if not tpl:
            raise ValueError(f"Template '{template_name}' não encontrado")
        self.call(
            # template.massadd não aceita mais "hosts" desde o 6.2
            "host.massadd",
            {"hosts": [{"hostid": h} for h in hostids], "templates": [{"templateid": tpl[0]["templateid"]}]},
        )
        return len(hostids)
