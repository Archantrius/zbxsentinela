#!/usr/bin/env bash
# Injeta falhas controladas em um laboratório (GNS3/EVE-NG ou VMs Linux) e
# registra o gabarito em lab/ground_truth.csv, para depois comparar com:
#
#   zbxsentinela evaluate-lab --truth lab/ground_truth.csv
#
# Execute NA MÁQUINA onde a falha deve acontecer (precisa de root para tc/ip).
# O nome do dispositivo deve ser o "Host name" usado no Zabbix.
#
# Uso:
#   sudo ./inject_faults.sh latency    <dispositivo> <interface> <minutos> [atraso_ms=25]
#   sudo ./inject_faults.sh loss       <dispositivo> <interface> <minutos> [perda_pct=10]
#   sudo ./inject_faults.sh degrade    <dispositivo> <interface> <minutos> [atraso_ms=25] [perda_pct=10]
#   sudo ./inject_faults.sh link-down  <dispositivo> <interface> <minutos>
#   sudo ./inject_faults.sh flap       <dispositivo> <interface> <minutos> [periodo_s=20]
#        ./inject_faults.sh cpu        <dispositivo> -           <minutos> [workers=nproc]
#        ./inject_faults.sh congestion <dispositivo> <servidor_iperf3> <minutos> [banda=900M]
#
# Os dispositivos afetados a jusante podem ser acrescentados ao gabarito com
#   AFFECTED="SW-ACC-01;AP-BLOCO-A" sudo -E ./inject_faults.sh link-down SW-DIST-01 eth1 10
set -euo pipefail

TRUTH="${TRUTH:-$(dirname "$0")/ground_truth.csv}"
[[ -f "$TRUTH" ]] || echo "name,kind,devices,start,end,description" > "$TRUTH"

kind="${1:?tipo de falha}"; device="${2:?dispositivo}"; target="${3:?interface/servidor}"; minutes="${4:?minutos}"
shift 4 || true
secs=$(( minutes * 60 ))
devices="$device${AFFECTED:+;$AFFECTED}"
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
name="L$(date +%s)"

cleanup_tc() { tc qdisc del dev "$target" root 2>/dev/null || true; }

log_truth() {
  local end; end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo "$name,$kind,$devices,$start,$end,\"$1\"" >> "$TRUTH"
  echo "[gabarito] $name $kind $devices $start → $end"
}

echo "[$(date +%T)] Injetando '$kind' em $device ($target) por $minutes min..."
case "$kind" in
  latency)
    delay="${1:-25}"; trap cleanup_tc EXIT
    tc qdisc replace dev "$target" root netem delay "${delay}ms" 5ms distribution normal
    sleep "$secs"; cleanup_tc; trap - EXIT
    log_truth "netem delay ${delay}ms em $target" ;;
  loss)
    loss="${1:-10}"; trap cleanup_tc EXIT
    tc qdisc replace dev "$target" root netem loss "${loss}%"
    sleep "$secs"; cleanup_tc; trap - EXIT
    log_truth "netem loss ${loss}% em $target" ;;
  degrade)
    delay="${1:-25}"; loss="${2:-10}"; trap cleanup_tc EXIT
    tc qdisc replace dev "$target" root netem delay "${delay}ms" 5ms loss "${loss}%"
    sleep "$secs"; cleanup_tc; trap - EXIT
    log_truth "netem delay ${delay}ms + loss ${loss}% em $target" ;;
  link-down)
    trap 'ip link set "$target" up' EXIT
    ip link set "$target" down; sleep "$secs"; ip link set "$target" up; trap - EXIT
    log_truth "interface $target desligada" ;;
  flap)
    period="${1:-20}"; end=$(( $(date +%s) + secs )); trap 'ip link set "$target" up' EXIT
    while (( $(date +%s) < end )); do
      ip link set "$target" down; sleep "$period"; ip link set "$target" up; sleep "$period"
    done
    trap - EXIT
    log_truth "interface $target oscilando a cada ${period}s (força reconvergência STP/MSTP)" ;;
  cpu)
    workers="${1:-$(nproc)}"
    if command -v stress-ng >/dev/null; then
      stress-ng --cpu "$workers" --cpu-load 90 --timeout "${secs}s" --quiet
    else
      echo "stress-ng ausente; usando laços de shell"
      for _ in $(seq "$workers"); do timeout "$secs" sh -c 'while :; do :; done' & done; wait || true
    fi
    log_truth "CPU a ~90% com $workers worker(s)" ;;
  congestion)
    bw="${1:-900M}"
    iperf3 -c "$target" -u -b "$bw" -t "$secs" -P 4 >/dev/null
    log_truth "iperf3 UDP ${bw} x4 fluxos até $target" ;;
  *)
    echo "tipo desconhecido: $kind" >&2; exit 1 ;;
esac
