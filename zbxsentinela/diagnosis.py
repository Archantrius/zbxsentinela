from __future__ import annotations

import json
import logging

import pandas as pd
import requests

from .correlation import Incident

log = logging.getLogger(__name__)

DISCLAIMER = ("Observação: as hipóteses resultam de correlação estatística e topológica "
              "e não confirmam a causa raiz; valide-as antes de agir.")


def fmt(v: float | None, unit: str = "") -> str:
    if v is None:
        return "—"
    if abs(v) >= 100:
        s = f"{v:,.0f}"
    elif abs(v) >= 10:
        s = f"{v:,.1f}"
    else:
        s = f"{v:,.2f}"
    s = s.replace(",", "X").replace(".", ",").replace("X", ".")
    return f"{s}{unit}"


def describe_contributor(c: dict) -> str:
    if c.get("missing"):
        return f"{c['label']}: sem dados (coleta não respondeu)"
    u = c.get("unit", "")
    sig = "+" if c["z"] > 0 else ""
    return (f"{c['label']} {fmt(c['value'], u)} (habitual {fmt(c['typical_low'], u)} a "
            f"{fmt(c['typical_high'], u)}; {sig}{fmt(c['z'])} desvios)")


def describe_contributors(contributors: list[dict]) -> str:
    strong = [c for c in contributors if c.get("strong")]
    shown = strong or [c for c in contributors if not c.get("missing")][:2]
    parts = [describe_contributor(c) for c in shown]
    missing = [c["label"] for c in contributors if c.get("missing")]
    if missing:
        parts.append("sem dados de " + ", ".join(missing) + " (coleta não respondeu)")
    return "; ".join(parts) or "combinação incomum de métricas"


def probable_causes(contributors: list[dict], unreachable: bool = False) -> list[str]:
    up = {c["metric"] for c in contributors if c.get("strong") and c.get("direction") == "acima"}
    down = {c["metric"] for c in contributors if c.get("strong") and c.get("direction") == "abaixo"}
    missing = {c["metric"] for c in contributors if c.get("missing")}
    traffic_up = bool(up & {"traffic_in", "traffic_out"})
    path_bad = bool(up & {"latency", "packet_loss"})
    causes: list[str] = []

    if unreachable:
        causes.append("Equipamento inacessível: falha de energia, travamento, enlace a montante ou ACL bloqueando ICMP")
    if "cpu" in up and traffic_up and path_bad:
        causes.append("Congestionamento intenso ou tempestade de broadcast/multicast (possível loop de camada 2)")
    elif "cpu" in up and path_bad:
        causes.append("Sobrecarga do plano de controle afetando o encaminhamento (tráfego destinado à CPU, ARP/broadcast excessivo, polling SNMP agressivo)")
    elif "cpu" in up:
        causes.append("Processo de controle consumindo CPU (recálculo de STP/roteamento, SNMP, logs ou ataque destinado ao equipamento)")
    if path_bad and "cpu" not in up and not unreachable:
        causes.append("Congestionamento ou degradação no caminho até o equipamento")
    if traffic_up and "cpu" not in up:
        causes.append("Pico de tráfego fora do padrão (backup, atualização em massa, varredura ou exfiltração)")
    if down & {"traffic_in", "traffic_out"}:
        causes.append("Queda de tráfego: possível perda de enlace, desvio de rota ou serviço parado")
    if "interface_errors" in up:
        causes.append("Problema físico na camada 1/2: cabo, transceptor, níveis óticos ou divergência de duplex")
    if "ports_down" in up:
        causes.append("Enlace desconectado ou instável (flapping), com possível mudança de topologia do STP")
    if "memory" in up:
        causes.append("Crescimento de memória: tabelas MAC/ARP/rotas em expansão ou vazamento de memória no sistema")
    if missing:
        causes.append("Coleta SNMP sem resposta: equipamento sobrecarregado, ACL/credencial alterada ou perda de conectividade")
    if not causes:
        causes.append("Combinação incomum de métricas, sem padrão conhecido: comparar com o histórico do equipamento")
    return causes


def _local(ts: pd.Timestamp, tz: str) -> str:
    return ts.tz_convert(tz).strftime("%d/%m/%Y %H:%M")


def rule_based(inc: Incident, tz: str = "America/Sao_Paulo") -> str:
    lines = [
        f"Incidente de severidade {inc.severity} envolvendo {len(inc.devices)} dispositivo(s), "
        f"de {_local(inc.start, tz)} a {_local(inc.end, tz)}.",
        "",
    ]
    if inc.hypotheses:
        h = inc.hypotheses[0]
        lines.append(f"Hipótese principal (confiança {h.confidence}): {h.title}.")
        for ev in h.evidence:
            lines.append(f"  • {ev}")
        lines.append("")

    lines.append("Métricas fora do comportamento habitual:")
    for e in inc.events:
        if e["kind"] == "anomaly":
            desc = describe_contributors(e.get("contributors") or [])
            lines.append(f"  • {e['device']}: {desc}")
        else:
            lines.append(f"  • {e['device']}: problema no Zabbix — {e.get('name')}")
    lines.append("")

    root_eps = [e for e in inc.events if e["kind"] == "anomaly" and e["device"] == inc.root_candidate]
    if root_eps:
        ep = max(root_eps, key=lambda e: e.get("peak_score", 0))
        lines.append(f"Possíveis causas para {inc.root_candidate}:")
        for c in probable_causes(ep.get("contributors") or [], ep.get("unreachable", False)):
            lines.append(f"  • {c}")
        lines.append("")

    actions = []
    for h in inc.hypotheses:
        for a in h.actions:
            if a not in actions:
                actions.append(a)
    if actions:
        lines.append("Sugestões de investigação:")
        lines.extend(f"  {i}. {a}" for i, a in enumerate(actions[:6], 1))
        lines.append("")

    if len(inc.hypotheses) > 1:
        lines.append("Hipóteses alternativas:")
        for h in inc.hypotheses[1:]:
            lines.append(f"  • {h.title} (confiança {h.confidence})")
        lines.append("")

    lines.append(DISCLAIMER)
    return "\n".join(lines)


def _facts(inc: Incident, tz: str) -> dict:
    d = inc.to_dict()
    d["start_local"] = _local(inc.start, tz)
    d["end_local"] = _local(inc.end, tz)
    for e in d["events"]:
        e.pop("peak_values", None)
    return d


PROMPT = """Você é um analista de operações de rede (NOC). Escreva, em português do Brasil,
um relatório técnico curto sobre o incidente abaixo, usando SOMENTE os fatos do JSON.

Regras:
- Não afirme que encontrou a causa raiz; fale em hipóteses e possíveis causas.
- Não invente métricas, equipamentos, valores ou eventos que não estejam no JSON.
- Cite os valores observados e o comportamento habitual quando disponíveis.
- Estrutura: 1) Resumo (2 frases); 2) Evidências; 3) Possíveis causas, da mais para a menos provável;
  4) Próximos passos de investigação (lista numerada, no máximo 6 itens).
- Use no máximo 250 palavras e não use markdown com títulos (#).

Fatos do incidente (JSON):
{facts}
"""


class Diagnoser:
    def __init__(self, settings):
        self.tz = settings["features"].get("timezone", "America/Sao_Paulo")
        self.llm = settings["diagnosis"]["llm"]

    def diagnose(self, inc: Incident) -> Incident:
        inc.diagnosis = rule_based(inc, self.tz)
        inc.diagnosis_source = "regras"
        if self.llm.get("enabled"):
            text = self._ollama(inc)
            if text:
                inc.diagnosis = text.strip() + "\n\n" + DISCLAIMER
                inc.diagnosis_source = f"llm:{self.llm['model']}"
        return inc

    def _ollama(self, inc: Incident) -> str | None:
        facts = json.dumps(_facts(inc, self.tz), ensure_ascii=False, indent=1, default=str)
        try:
            r = requests.post(
                f"{self.llm['url'].rstrip('/')}/api/chat",
                json={
                    "model": self.llm["model"],
                    "stream": False,
                    "options": {"temperature": 0.2},
                    "messages": [{"role": "user", "content": PROMPT.format(facts=facts)}],
                },
                timeout=self.llm.get("timeout", 60),
            )
            r.raise_for_status()
            return r.json()["message"]["content"]
        except Exception as exc:
            log.warning("LLM indisponível (%s); mantendo diagnóstico por regras", exc)
            return None
