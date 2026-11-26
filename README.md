# ZbxSentinela

Detecção de anomalias e correlação de incidentes de rede como extensão do [Zabbix](https://www.zabbix.com/).

O ZbxSentinela lê pela API as métricas que o Zabbix já coleta (SNMP, ICMP, agente), aprende o comportamento normal de cada equipamento com Isolation Forest e correlaciona os desvios usando a topologia da rede. Os resultados voltam ao Zabbix como itens e triggers de um template próprio, então alertas, ações e notificações continuam sendo os do Zabbix.

![Dashboard](docs/dashboard.png)

## Funcionalidades

- Um modelo por equipamento, com perfil por hora do dia e fim de semana
- Explicação de cada alerta: quais métricas fugiram do habitual e quanto
- Correlação por topologia: queda em cascata, problema a montante, enlace com erros físicos, reconvergência de anel MSTP
- Diagnóstico em texto por regras, ou por um modelo de linguagem local via [Ollama](https://ollama.com/) (opcional)
- Template Zabbix com itens trapper e triggers para os resultados
- API REST e dashboard web
- Simulador de rede de campus, inclusive com hosts simulados dentro do próprio Zabbix
- Avaliação contra limites fixos (precisão, recall, falsos positivos, tempo de detecção)

## Requisitos

- Python 3.10 ou mais novo
- Zabbix 6.0 a 8.0, com um token de API (*Users → API tokens*)
- Acesso do ZbxSentinela à porta 10051 do servidor Zabbix (trapper)

## Instalação

```bash
git clone https://github.com/Archantrius/zbxsentinela.git
cd zbxsentinela
python3 -m venv .venv
source .venv/bin/activate        # fish shell: source .venv/bin/activate.fish
pip install -e ".[dev,postgres]"
python -m pytest -q
```

Para ver funcionando sem Zabbix:

```bash
zbxsentinela demo --show
zbxsentinela serve --db sqlite:///data/demo.db    # http://localhost:8000
```

## Uso com o Zabbix

```bash
export ZABBIX_URL=http://localhost/zabbix/api_jsonrpc.php
export ZABBIX_API_TOKEN=...

zbxsentinela groups                         # grupos de hosts existentes
zbxsentinela -g "Switches" check            # métricas encontradas em cada host
zbxsentinela -g "Switches" setup-zabbix --link
zbxsentinela -g "Switches" train --days 14
zbxsentinela -g "Switches" serve --worker   # dashboard + análise a cada 2 min
```

O grupo também pode ser definido em `zabbix.host_groups` no `config/config.yaml` ou na variável `ZABBIX_HOST_GROUPS`. O padrão é `ZbxSentinela`; `zbxsentinela add-hosts SW-01 SW-02` cria esse grupo com os hosts indicados.

Cada equipamento precisa de algumas horas de histórico (200 amostras) para ganhar um modelo; o ideal são 7 a 14 dias. Enquanto isso, o `serve --worker` tenta treinar de novo a cada hora.

### Sem equipamentos reais

O comando `sim-zabbix` cria no Zabbix os 13 equipamentos da rede de exemplo (`config/topology.yaml`), com itens trapper que usam as mesmas chaves dos templates SNMP/ICMP, e envia dias de histórico retroativo:

```bash
zbxsentinela sim-zabbix --days 7
zbxsentinela -g "ZbxSentinela Lab" train --days 7
zbxsentinela sim-zabbix --days 0 --live --fault F5   # dados ao vivo, loop L2 em 5 min
zbxsentinela -g "ZbxSentinela Lab" serve --worker    # em outro terminal
```

Falhas disponíveis: F1 CPU elevada, F2 tráfego noturno, F3 vazamento de memória, F4 latência e perda, F5 loop de camada 2, F6 reconvergência MSTP, F7 erros de CRC, F8 queda de switch de distribuição. `sim-zabbix --remove` apaga os hosts simulados.

### Docker

```bash
cp .env.example .env
docker compose up -d                  # PostgreSQL + Zabbix 7.0 + ZbxSentinela
docker compose --profile llm up -d    # inclui o Ollama
```

Zabbix em http://localhost:8080 (Admin / zabbix), dashboard em http://localhost:8000.

## Comandos

| Comando | Descrição |
|---|---|
| `check` | Testa a conexão e mostra os itens mapeados por host |
| `groups` | Lista os grupos de hosts |
| `add-hosts HOST...` | Adiciona hosts ao grupo analisado |
| `setup-zabbix [--link]` | Importa o template e vincula aos hosts |
| `train [--days N]` | Treina os modelos com o histórico |
| `cycle` | Executa um ciclo de detecção |
| `run` | Ciclos contínuos |
| `serve [--worker]` | API e dashboard, opcionalmente com os ciclos |
| `demo` | Popula um banco local com dados simulados |
| `evaluate` | Compara ML e limites fixos no simulador |
| `sim-zabbix` | Hosts simulados no Zabbix |
| `evaluate-lab` | Compara ML e limites fixos com dados do Zabbix e um gabarito de falhas |

## Configuração

`config/config.yaml` define a conexão, o intervalo de análise, os parâmetros do modelo e o mapeamento de métricas. Cada métrica (`cpu`, `memory`, `latency`, `packet_loss`, `traffic_in`, `traffic_out`, `interface_errors`, `ports_down`) tem uma lista de padrões de chave de item, em ordem de prioridade. Fabricantes com chaves diferentes são atendidos acrescentando padrões ali; o `check` mostra o que ficou sem mapeamento.

`config/topology.yaml` descreve os enlaces, as raízes, os anéis e, opcionalmente, o caminho lógico do MSTP. A descoberta de hosts do Zabbix não fornece essa informação.

Variáveis de ambiente: `ZABBIX_URL`, `ZABBIX_API_TOKEN`, `ZABBIX_USER`, `ZABBIX_PASSWORD`, `ZABBIX_HOST_GROUPS`, `ZABBIX_SENDER_SERVER`, `ZABBIX_SENDER_PORT`, `ZBXSENTINELA_CONFIG`, `ZBXSENTINELA_DB_URL`, `ZBXSENTINELA_LLM_ENABLED`, `OLLAMA_URL`, `OLLAMA_MODEL`.

## Como funciona

1. O coletor busca o histórico pela API e monta séries regulares por equipamento.
2. O Isolation Forest de cada equipamento dá um score a cada intervalo. Um z-score robusto (mediana/MAD por hora) cobre desvios em métricas que eram constantes no treino e serve para explicar o alerta. O alerta exige dois intervalos anômalos seguidos.
3. Episódios próximos no tempo e relacionados na topologia viram um incidente, com hipóteses ordenadas por confiança. Problemas do Zabbix entram como evidência.
4. O diagnóstico é gravado no banco (SQLite ou PostgreSQL) e enviado ao Zabbix:

| Item | Trigger |
|---|---|
| `zbxsentinela.anomaly.score` | sem análise há 30 min |
| `zbxsentinela.anomaly.flag` | comportamento anômalo; anomalia persistente há 15 min |
| `zbxsentinela.anomaly.details` | |
| `zbxsentinela.incident.root`, `zbxsentinela.incident.text` | possível origem de incidente correlacionado |

As hipóteses são possibilidades a investigar, não causa raiz confirmada.

## Avaliação

`zbxsentinela evaluate --runs 3` no simulador (8 falhas, 13 equipamentos, 2 dias de teste por execução):

| Detector | Precisão | Recall | FP/dia | Tempo médio de detecção |
|---|---|---|---|---|
| ZbxSentinela | 96,3% | 100% | 0,3 | 10,4 min |
| Só Isolation Forest | 97,8% | 70,8% | 0,2 | 8,9 min |
| Limites fixos (macros padrão do Zabbix) | 93,3% | 50,0% | 0,3 | 4,8 min |

O tempo médio inclui um vazamento de memória lento, detectado em cerca de 40 min; as outras falhas são detectadas em 2 min. Os limites fixos não pegam as falhas que ficam abaixo deles (CPU em 65%, +25 ms de latência, tráfego noturno, erros de CRC baixos). Dados sintéticos são mais comportados que uma rede real, então esses números servem para comparar abordagens, não como expectativa de produção.

Em laboratório (GNS3, EVE-NG ou VMs), `lab/inject_faults.sh` provoca falhas com `tc netem`, `iperf3`, `stress-ng` e queda de interfaces, registrando um gabarito em `lab/ground_truth.csv` para o `evaluate-lab`.

## Estrutura

```
zbxsentinela/     código (coletor, modelos, correlação, diagnóstico, API, dashboard)
config/           config.yaml e topology.yaml
zabbix/           template ZbxSentinela
lab/              injeção de falhas
tests/            testes com Zabbix e trapper falsos
docker/           inicialização do PostgreSQL
```

## Licença

MIT
