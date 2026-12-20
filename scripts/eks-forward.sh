#!/usr/bin/env bash
# M5e: reach the EKS lab from this machine on the lab's usual localhost ports, so the lab CLIs
# run unchanged with SAW_LAB_TARGET=eks (ADR 0021).
#
#   ./scripts/eks-forward.sh start    open the port-forwards (in the background)
#   ./scripts/eks-forward.sh status   which are listening
#   ./scripts/eks-forward.sh stop     close them
#
# Each forward runs in a loop, so it reconnects when its pod restarts (validation case 8 stops
# and restarts OPA). Every port binds to 127.0.0.1 only. There is deliberately no forward to
# the FHIR store: the FHIR MCP server is the only way in, as in the local lab.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/lab/out/eks"
PIDS="$OUT/forward.pids"
LOG="$OUT/forward.log"
mkdir -p "$OUT"

pg_port=15432
if [[ -f "$ROOT/lab/.env" ]]; then
  p=$(grep -E '^LAB_POSTGRES_PORT=' "$ROOT/lab/.env" | cut -d= -f2 || true)
  [[ -n "$p" ]] && pg_port=$p
fi
llm_port=$(jq -r .local_port "$ROOT/k8s/eks.lock.json")

# namespace service local:remote
FORWARDS="saw keycloak 8080:8080
saw opa 8181:8181
saw postgres $pg_port:5432
saw mcp-matters 8701:8000
saw mcp-idp 8702:8000
saw approvals 8703:8000
saw edge 8704:8000
saw mcp-incidents 8705:8000
saw mcp-fhir 8706:8000
saw mcp-records 8707:8000
llm vllm $llm_port:8000"

listening() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

stop() {
  if [[ -f "$PIDS" ]]; then
    while read -r pid; do
      kill "$pid" 2>/dev/null
      pkill -P "$pid" 2>/dev/null
    done < "$PIDS"
    rm -f "$PIDS"
  fi
  sleep 1
  echo "port-forwards stopped"
}

status() {
  local bad=0
  while read -r ns svc ports; do
    local port=${ports%%:*}
    if listening "$port"; then echo "ok    127.0.0.1:$port -> $ns/$svc"; else echo "DOWN  127.0.0.1:$port -> $ns/$svc"; bad=1; fi
  done <<<"$FORWARDS"
  return $bad
}

start() {
  command -v kubectl >/dev/null || { echo "missing: kubectl"; exit 1; }
  [[ -f "$PIDS" ]] && stop >/dev/null
  local busy=""
  while read -r ns svc ports; do
    listening "${ports%%:*}" && busy="$busy ${ports%%:*}"
  done <<<"$FORWARDS"
  if [[ -n "$busy" ]]; then
    echo "Ports already in use:$busy"
    echo "Stop the local lab first (make lab-down), then run this again."
    exit 1
  fi
  : > "$LOG"
  while read -r ns svc ports; do
    ( while :; do
        kubectl -n "$ns" port-forward --address 127.0.0.1 "svc/$svc" "$ports" >>"$LOG" 2>&1
        sleep 1
      done ) &
    echo $! >> "$PIDS"
  done <<<"$FORWARDS"
  for _ in $(seq 1 30); do
    status >/dev/null && break
    sleep 1
  done
  status || { echo "Some forwards are down; see lab/out/eks/forward.log"; exit 1; }
  echo
  echo "Now, in this shell: export SAW_LAB_TARGET=eks"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) echo "usage: $0 start|status|stop"; exit 2 ;;
esac
