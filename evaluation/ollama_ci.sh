#!/usr/bin/env bash
set -euo pipefail

pid_file="${RUNNER_TEMP:?}/monolith-ollama.pid"
log_file="$RUNNER_TEMP/monolith-ollama.log"

start_ollama() {
  ollama serve >> "$log_file" 2>&1 &
  local pid=$!
  printf '%s\n' "$pid" > "$pid_file"
  for _ in {1..60}; do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    if curl --max-time 2 -fs http://127.0.0.1:11434/api/tags >/dev/null; then return; fi
    sleep 1
  done
  tail -60 "$log_file" >&2
  return 1
}

restart_ollama() {
  local pid
  read -r pid < "$pid_file"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill "$pid" 2>/dev/null || true
  for _ in {1..15}; do
    if ! kill -0 "$pid" 2>/dev/null || [[ $(ps -p "$pid" -o stat=) == Z* ]]; then
      start_ollama
      return
    fi
    sleep 1
  done
  echo "Ollama did not stop after SIGTERM" >&2
  tail -60 "$log_file" >&2
  return 1
}

retry_model_timeout() {
  local stage=$1 status
  shift
  if "$@"; then return 0; else status=$?; fi
  if [[ $status != 75 ]]; then return "$status"; fi
  printf 'Restarting Ollama and retrying %s after the inference timeout.\n' "$stage" >&2
  restart_ollama
  "$@"
}

case "$1" in
  start) start_ollama ;;
  evaluate)
    retry_model_timeout "$2" python evaluation/real_models.py trace --model "$2" \
      --external evaluation/results/external.json --output "$3"
    ;;
  smoke)
    restart_ollama
    retry_model_timeout "the protected-agent smoke test" python scripts/native_smoke.py --backend ollama
    ;;
  *)
    echo "Usage: $0 start | evaluate MODEL REPORT | smoke" >&2
    exit 2
    ;;
esac
