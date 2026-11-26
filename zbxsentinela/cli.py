from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import defaultdict
from pathlib import Path

import pandas as pd

from .config import load_settings
from .zabbix_api import HostGroupNotFound, ZabbixAPIError

log = logging.getLogger("zbxsentinela")
ROOT = Path(__file__).resolve().parent.parent


def _settings(args):
    s = load_settings(args.config)
    if getattr(args, "db", None):
        s.raw["storage"]["url"] = args.db
    if getattr(args, "all_hosts", False):
        s.raw["zabbix"]["host_groups"] = []
    elif getattr(args, "group", None):
        s.raw["zabbix"]["host_groups"] = args.group
    return s


def _zabbix(settings):
    from .collector import ZabbixCollector
    from .zabbix_api import ZabbixAPI

    api = ZabbixAPI.from_settings(settings)
    return api, ZabbixCollector(api, settings)


def _sentinela(settings):
    from .pipeline import ZbxSentinela
    from .zabbix_sender import ZabbixSender

    api, collector = _zabbix(settings)
    sender = ZabbixSender.from_settings(settings) if settings["zabbix"]["sender"]["enabled"] else None
    return ZbxSentinela(settings, collector=collector, sender=sender)


def cmd_check(args):
    s = _settings(args)
    api, col = _zabbix(s)
    print(f"Zabbix {api.version} — {s['zabbix']['url']}")
    print(f"Hosts nos grupos {s['zabbix']['host_groups']}: {len(col.hosts)}")
    cover: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for ref in col.items.values():
        cover[ref.device][ref.metric] += 1
    metrics = list(s["metrics"])
    print()
    print(f"{'Host':<24}" + "".join(f"{m[:10]:>11}" for m in metrics))
    for h in col.hosts:
        row = cover.get(h["host"], {})
        print(f"{h['host']:<24}" + "".join(f"{row.get(m, 0) or '—':>11}" for m in metrics))
    print("\nNúmeros = itens encontrados por métrica. '—' = nenhum item: ajuste 'metrics' no config.yaml")
    print("se o fabricante usar outra chave (ex.: CPU de switches Datacom/Huawei).")
    topo_path = s.path("correlation", "topology_file")
    from .correlation import Topology

    topo = Topology.load(topo_path)
    missing = [h["host"] for h in col.hosts if h["host"] not in topo]
    if missing:
        print(f"\nHosts ausentes da topologia ({topo_path}): {', '.join(missing)}")
    api.close()


def cmd_groups(args):
    s = _settings(args)
    from .zabbix_api import ZabbixAPI

    api = ZabbixAPI.from_settings(s)
    configured = set(s["zabbix"]["host_groups"])
    print(f"Grupos de hosts no Zabbix {api.version}:\n")
    for name, n in api.host_groups():
        mark = "  ← configurado" if name in configured else ""
        print(f"  {n:>4} host(s)  {name}{mark}")
    print("\nEscolha com -g/--group, ZABBIX_HOST_GROUPS ou zabbix.host_groups no config.yaml.")
    api.close()


def cmd_add_hosts(args):
    s = _settings(args)
    from .zabbix_api import ZabbixAPI

    group = (s["zabbix"]["host_groups"] or ["ZbxSentinela"])[0]
    api = ZabbixAPI.from_settings(s)
    n = api.add_hosts_to_group(group, args.hosts)
    print(f"{n} host(s) adicionado(s) ao grupo '{group}' (criado se não existia).")
    api.close()


def cmd_setup_zabbix(args):
    s = _settings(args)
    api, col = _zabbix(s)
    tpl = (ROOT / "zabbix" / "template_zbxsentinela.yaml").read_text(encoding="utf-8")
    api.import_template(tpl)
    print("Template 'ZbxSentinela' importado.")
    if args.link:
        n = api.link_template("ZbxSentinela", col.hostids)
        print(f"Template vinculado a {n} host(s). O servidor Zabbix leva até ~1 min para aceitar os itens trapper.")
    api.close()


def cmd_train(args):
    s = _settings(args)
    sentinela = _sentinela(s)
    n = sentinela.train(args.days)
    print(f"{n} modelo(s) treinado(s) e salvo(s) em {s.path('detector', 'models_dir')}")


def cmd_cycle(args):
    sentinela = _sentinela(_settings(args))
    res = sentinela.cycle()
    print(res.summary())
    for inc in res.incidents:
        if inc.status == "aberto":
            print(f"\n=== Incidente {inc.id} ({inc.severity}) ===\n{inc.diagnosis}")


def cmd_run(args):
    _sentinela(_settings(args)).run_forever()


def cmd_serve(args):
    import uvicorn

    from .api import create_app

    s = _settings(args)
    app = create_app(s, worker=args.worker)
    uvicorn.run(app, host=args.host or s["api"]["host"], port=args.port or s["api"]["port"])


def cmd_demo(args):
    from . import simulator
    from .correlation import Correlator, Topology
    from .pipeline import ZbxSentinela
    from .storage import Storage

    s = _settings(args)
    if not args.db:
        s.raw["storage"]["url"] = "sqlite:///data/demo.db"
    s.raw["detector"]["models_dir"] = "data/models-demo"
    db_file = s.raw["storage"]["url"].replace("sqlite:///", "")
    if s.raw["storage"]["url"].startswith("sqlite:///"):
        p = Path(db_file) if Path(db_file).is_absolute() else s.base_dir / db_file
        for suffix in ("", "-wal", "-shm"):
            Path(str(p) + suffix).unlink(missing_ok=True)

    freq = s["features"]["resample"]
    print("Gerando 14 dias de treino e ~44 h de teste com 8 falhas injetadas...")
    train, test, faults = simulator.dataset(14, (44 * 60 + 10) / 1440, freq=freq, seed=args.seed)

    sentinela = ZbxSentinela(s, storage=Storage.from_settings(s))
    sentinela.topology = Topology(simulator.TOPOLOGY)
    sentinela.correlator = Correlator(sentinela.topology, s["correlation"]["window_minutes"], s["correlation"]["min_children"])
    t = time.time()
    n = sentinela.train_frames(train)
    print(f"{n} modelos treinados em {time.time() - t:.1f}s")

    end = max(df.index.max() for df in test.values()) + pd.Timedelta(freq)
    start = min(df.index.min() for df in test.values())
    res, _ = sentinela.process_frames(test, now=end, horizon=end - start + pd.Timedelta(hours=1))
    print(res.summary())
    print("\nIncidentes:")
    for inc in sorted(res.incidents, key=lambda i: i.start):
        local = inc.start.tz_convert(s["features"]["timezone"]).strftime("%d/%m %H:%M")
        print(f"  {local}  [{inc.severity:<7}] {inc.status:<9} {inc.hypotheses[0].title}")
    print("\nFalhas injetadas (gabarito):")
    for f in faults:
        print(f"  {f.start.tz_convert(s['features']['timezone']).strftime('%d/%m %H:%M')}  {f.name} {f.description}")
    if args.show:
        last = max(res.incidents, key=lambda i: i.start)
        print(f"\n=== Diagnóstico do incidente mais recente ({last.id}) ===\n{last.diagnosis}")
    print(f"\nPara ver no dashboard:  zbxsentinela serve --db {s['storage']['url']}")


def cmd_evaluate(args):
    from . import simulator
    from .baseline import ThresholdDetector
    from .detector import AnomalyDetector
    from .evaluation import evaluate, format_reports

    s = _settings(args)
    s.raw["detector"]["models_dir"] = "data/models-eval"
    freq = s["features"]["resample"]
    all_reports = []
    for seed in range(args.seed, args.seed + args.runs):
        end = pd.Timestamp("2026-11-23T13:00Z") - pd.Timedelta(days=7 * (seed - args.seed))
        train, test, faults = simulator.dataset(14, args.days, freq=freq, end=end, seed=seed)
        det = AnomalyDetector(s)
        det.fit(train)
        scored = det.score(test)
        base = ThresholdDetector()
        base.fit(train)
        bscored = base.score(test)
        ml_only = scored.copy()
        k = s["detector"]["min_consecutive"]
        ml_only["alert"] = ml_only.groupby("device")["if_flag"].transform(
            lambda x: x.astype(int).rolling(k, min_periods=k).sum().eq(k))
        reports = [
            evaluate("ZbxSentinela (IF + z)", scored[["ts", "device", "alert"]], faults, freq, args.days),
            evaluate("Só Isolation Forest", ml_only[["ts", "device", "alert"]], faults, freq, args.days),
            evaluate("Limites fixos (Zabbix)", bscored[["ts", "device", "alert"]], faults, freq, args.days),
        ]
        print(f"\n######## Execução seed={seed} ########")
        print(format_reports(reports, faults))
        all_reports.append(reports)

    if args.runs > 1:
        print("\nMédia das execuções")
        print("-" * 72)
        for i, name in enumerate(r.name for r in all_reports[0]):
            rs = [run[i] for run in all_reports]
            ttd = [r.mean_ttd_min for r in rs if r.mean_ttd_min is not None]
            print(f"{name:<28} precisão {sum(r.precision for r in rs) / len(rs) * 100:5.1f}%  "
                  f"recall {sum(r.recall for r in rs) / len(rs) * 100:5.1f}%  "
                  f"FP/dia {sum(r.fp_per_day for r in rs) / len(rs):4.1f}  "
                  f"TTD {sum(ttd) / len(ttd) if ttd else float('nan'):5.1f} min")
    if args.json:
        Path(args.json).write_text(json.dumps(
            [[r.__dict__ for r in run] for run in all_reports], indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nResultados salvos em {args.json}")


def _utc(value) -> pd.Timestamp:
    ts = pd.Timestamp(value)
    return ts.tz_convert("UTC") if ts.tzinfo else ts.tz_localize("UTC")


def load_truth(path: str):
    from .simulator import Fault

    df = pd.read_csv(path)
    return [Fault(str(r["name"]), str(r["kind"]), str(r["devices"]).split(";"), _utc(r["start"]), _utc(r["end"]),
                  str(r.get("description", ""))) for _, r in df.iterrows()]


def cmd_evaluate_lab(args):
    from .baseline import ThresholdDetector
    from .detector import AnomalyDetector
    from .evaluation import evaluate, format_reports
    from .features import build_frames

    s = _settings(args)
    s.raw["detector"]["models_dir"] = "data/models-lab"
    faults = load_truth(args.truth)
    if not faults:
        sys.exit("Gabarito vazio")
    first = min(f.start for f in faults)
    test_start = first - pd.Timedelta(hours=args.margin_hours)
    test_end = max(f.end for f in faults) + pd.Timedelta(hours=args.margin_hours)
    train_start = test_start - pd.Timedelta(days=args.train_days)

    api, col = _zabbix(s)
    f = s["features"]
    long_df = col.fetch(int(train_start.timestamp()), int(test_end.timestamp()))
    frames = build_frames(long_df, s["metrics"], f["resample"], f["max_gap_fill"])
    train = {d: df[df.index < test_start] for d, df in frames.items()}
    test = {d: df[(df.index >= test_start) & (df.index <= test_end)] for d, df in frames.items()}

    det = AnomalyDetector(s)
    det.fit(train)
    scored = det.score(test)
    base = ThresholdDetector()
    base.fit(train)
    bscored = base.score({d: df for d, df in test.items() if d in det.models})
    days = (test_end - test_start).total_seconds() / 86400
    reports = [
        evaluate("ZbxSentinela (IF + z)", scored[["ts", "device", "alert"]], faults, f["resample"], days, args.tolerance),
        evaluate("Limites fixos (Zabbix)", bscored[["ts", "device", "alert"]], faults, f["resample"], days, args.tolerance),
    ]
    print(f"Treino: {train_start:%d/%m %H:%M} a {test_start:%d/%m %H:%M} UTC · "
          f"teste: até {test_end:%d/%m %H:%M} UTC · {len(det.models)} modelos")
    print(format_reports(reports, faults))
    api.close()


def cmd_sim_zabbix(args):
    from . import simulator, zabbix_sim
    from .zabbix_api import ZabbixAPI
    from .zabbix_sender import ZabbixSender

    s = _settings(args)
    api = ZabbixAPI.from_settings(s)
    if args.remove:
        n = zabbix_sim.remove(api)
        print(f"{n} host(s) simulado(s) removido(s) do Zabbix.")
        return
    sender = ZabbixSender.from_settings(s)
    freq = s["features"]["resample"]
    ng_tpl = (ROOT / "zabbix" / "template_zbxsentinela.yaml").read_text(encoding="utf-8")
    names = zabbix_sim.setup(api, args.hostgroup, ng_tpl)
    print(f"{len(names)} hosts simulados prontos no grupo '{args.hostgroup}'.")
    tz = s["features"]["timezone"]

    if args.days > 0:
        end = pd.Timestamp.now(tz="UTC").floor(freq)
        if args.with_faults:
            test_days = min(2.0, args.days / 2)
            train, test, faults = simulator.dataset(args.days - test_days, test_days, freq=freq, end=end,
                                                    seed=args.seed)
            frames = {d: pd.concat([train[d], test[d]]) for d in train}
            truth = s.base_dir / "lab" / "ground_truth_sim.csv"
            zabbix_sim.write_truth(faults, truth)
        else:
            frames = simulator.normal_traffic(end - pd.Timedelta(days=args.days), end, freq, args.seed)
            faults = []
        start = end - pd.Timedelta(days=args.days)
        if zabbix_sim.has_history(api, start, end):
            print("Os hosts simulados já têm histórico nesse período; o envio retroativo foi pulado para não\n"
                  "duplicar valores. Para recomeçar: zbxsentinela sim-zabbix --remove (e rode de novo).")
            faults = []
        else:
            values = zabbix_sim.frames_to_values(frames, s["metrics"])
            print(f"Enviando {args.days:g} dia(s) de histórico: {len(values):,} valores "
                  "(pode levar alguns minutos)".replace(",", "."))
            zabbix_sim.wait_until_accepted(sender, values[0])
            ok, failed = zabbix_sim.send_all(sender, values[1:])
            print(f"Histórico enviado: {ok + 1:,} aceitos, {failed:,} rejeitados.".replace(",", "."))
        if faults:
            print(f"\n{len(faults)} falhas injetadas nos últimos {test_days:g} dia(s); gabarito em {truth}:")
            for f in faults:
                print(f"  {f.start.tz_convert(tz):%d/%m %H:%M}  {f.name} {f.description}")

    group_opt = f'-g "{args.hostgroup}"'
    print(f"\nPróximos passos:\n  zbxsentinela {group_opt} train --days {max(args.days, 1):g}\n"
          f"  zbxsentinela {group_opt} serve --worker")
    if args.with_faults:
        print(f"  zbxsentinela {group_opt} evaluate-lab --truth lab/ground_truth_sim.csv "
              f"--train-days {max(args.days - 2.5, 0.5):g}")

    if args.live:
        now = pd.Timestamp.now(tz="UTC").floor(freq)
        live_faults = [zabbix_sim.schedule_fault(name, now + pd.Timedelta(minutes=args.fault_in))
                       for name in (args.fault or [])]
        if live_faults:
            zabbix_sim.write_truth(live_faults, s.base_dir / "lab" / "ground_truth.csv", append=True)
            for f in live_faults:
                print(f"Falha agendada: {f.name} ({f.kind}) em {', '.join(f.devices)} das "
                      f"{f.start.tz_convert(tz):%H:%M} às {f.end.tz_convert(tz):%H:%M}")
        print("\nModo ao vivo: enviando valores a cada intervalo (Ctrl+C para parar).")
        try:
            zabbix_sim.live_loop(sender, s["metrics"], freq, live_faults)
        except KeyboardInterrupt:
            print("\nSimulação ao vivo encerrada.")
    api.close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="zbxsentinela", description="ZbxSentinela — monitoramento inteligente sobre o Zabbix")
    p.add_argument("-c", "--config", help="arquivo YAML (padrão: $ZBXSENTINELA_CONFIG ou config/config.yaml)")
    p.add_argument("--db", help="URL do banco (sobrescreve storage.url)")
    p.add_argument("-g", "--group", action="append", metavar="GRUPO",
                   help="grupo de hosts a analisar (pode repetir); sobrescreve zabbix.host_groups")
    p.add_argument("--all-hosts", action="store_true", help="analisa todos os hosts habilitados, sem filtrar por grupo")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("check", help="testa a conexão e mostra o mapeamento de itens").set_defaults(func=cmd_check)
    sub.add_parser("groups", help="lista os grupos de hosts do Zabbix").set_defaults(func=cmd_groups)
    sp = sub.add_parser("add-hosts", help="coloca hosts no grupo analisado (cria o grupo se preciso)")
    sp.add_argument("hosts", nargs="+", metavar="HOST", help="nome técnico (Host name) no Zabbix")
    sp.set_defaults(func=cmd_add_hosts)
    sp = sub.add_parser("setup-zabbix", help="importa o template 'ZbxSentinela' no Zabbix")
    sp.add_argument("--link", action="store_true", help="vincula o template aos hosts monitorados")
    sp.set_defaults(func=cmd_setup_zabbix)
    sp = sub.add_parser("train", help="treina os modelos com o histórico do Zabbix")
    sp.add_argument("--days", type=float, help="dias de histórico (padrão: runtime.train_days)")
    sp.set_defaults(func=cmd_train)
    sub.add_parser("cycle", help="executa um único ciclo de detecção").set_defaults(func=cmd_cycle)
    sub.add_parser("run", help="executa ciclos continuamente").set_defaults(func=cmd_run)
    sp = sub.add_parser("serve", help="API REST e dashboard")
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    sp.add_argument("--worker", action="store_true", help="também executa os ciclos de detecção")
    sp.set_defaults(func=cmd_serve)
    sp = sub.add_parser("demo", help="popula o banco com dados simulados (sem Zabbix)")
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--show", action="store_true", help="mostra o diagnóstico do incidente mais recente")
    sp.set_defaults(func=cmd_demo)
    sp = sub.add_parser("evaluate", help="compara ML e limites fixos no simulador")
    sp.add_argument("--days", type=float, default=2)
    sp.add_argument("--runs", type=int, default=1)
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--json", help="salva os resultados em JSON")
    sp.set_defaults(func=cmd_evaluate)

    sp = sub.add_parser("sim-zabbix", help="cria hosts simulados no Zabbix com histórico e dados ao vivo")
    sp.add_argument("--hostgroup", default="ZbxSentinela Lab", help="grupo dos hosts simulados")
    sp.add_argument("--days", type=float, default=7, help="dias de histórico retroativo (0 = nenhum)")
    sp.add_argument("--with-faults", action="store_true",
                    help="injeta as 8 falhas de teste no fim do histórico e grava o gabarito")
    sp.add_argument("--live", action="store_true", help="continua enviando dados atuais a cada intervalo")
    sp.add_argument("--fault", action="append", metavar="F1..F8", help="falha a provocar no modo ao vivo")
    sp.add_argument("--fault-in", type=float, default=5, help="minutos até a falha começar (modo ao vivo)")
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--remove", action="store_true", help="remove os hosts simulados do Zabbix")
    sp.set_defaults(func=cmd_sim_zabbix)
    sp = sub.add_parser("evaluate-lab", help="avalia com dados do Zabbix e o gabarito de lab/inject_faults.sh")
    sp.add_argument("--truth", default="lab/ground_truth.csv")
    sp.add_argument("--train-days", type=float, default=7)
    sp.add_argument("--margin-hours", type=float, default=2, help="período normal antes/depois das falhas")
    sp.add_argument("--tolerance", type=int, default=10, help="minutos de tolerância após o fim da falha")
    sp.set_defaults(func=cmd_evaluate_lab)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not args.verbose:
        logging.getLogger("zbxsentinela").setLevel(logging.WARNING if args.cmd in {"demo", "evaluate"} else logging.INFO)
    try:
        args.func(args)
    except HostGroupNotFound as exc:
        print(f"\nErro: {exc}.", file=sys.stderr)
        if exc.available:
            print("\nGrupos existentes no Zabbix:", file=sys.stderr)
            for name, n in exc.available:
                print(f"  {n:>4} host(s)  {name}", file=sys.stderr)
        print("\nOpções:\n"
              "  • usar um grupo existente:   zbxsentinela -g \"Nome do grupo\" check\n"
              "    (ou ZABBIX_HOST_GROUPS, ou zabbix.host_groups no config.yaml)\n"
              "  • analisar todos os hosts:   zbxsentinela --all-hosts check\n"
              "  • criar o grupo ZbxSentinela: zbxsentinela add-hosts HOST1 HOST2 ...", file=sys.stderr)
        return 1
    except ZabbixAPIError as exc:
        print(f"\nErro da API do Zabbix: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
