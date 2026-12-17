#!/bin/bash
# pull-watch.sh — run `docker model pull` with a status line that keeps updating.
#
# Usage:  bash pull-watch.sh ai/qwen2.5
#
# Every INTERVAL seconds it prints: time, elapsed, data on disk in the model store,
# download speed, and the pull's own latest message. If the store stops growing for
# STALL_AFTER seconds it prints STALLED (the pull may still be verifying the file),
# and it keeps watching until the pull exits. Works with macOS's built-in bash 3.2.

MODEL="${1:-ai/qwen2.5}"
INTERVAL="${INTERVAL:-5}"
STALL_AFTER="${STALL_AFTER:-60}"
STORE="${MODEL_STORE:-$HOME/.docker/models}"
LOG="${TMPDIR:-/tmp}/pull-watch.$$.log"

size_kb() { du -sk "$STORE" 2>/dev/null | awk '{print $1+0}'; }
human() { awk -v k="$1" 'BEGIN{ if (k>=1048576) printf "%.2f GB", k/1048576; else printf "%.0f MB", k/1024 }'; }
# Docker prints its progress bar only to a terminal, so the pull runs under `script`, which gives it
# a pseudo-terminal; escape codes are stripped before showing its latest line.
clean_log() { tr '\r' '\n' < "$LOG" | perl -pe 's/\e\[[0-9;?]*[A-Za-z]//g; s/\^D//g; s/[\x00-\x08\x0b-\x1f]//g' | grep -v '^[[:space:]]*$'; }
last_msg() { clean_log | tail -1 | cut -c1-110; }

echo "Pulling $MODEL  (store: $STORE, status every ${INTERVAL}s, log: $LOG)"
[ -d "$STORE" ] || echo "note: $STORE not found yet; sizes will show 0 until the pull creates it (set MODEL_STORE=... to override)"

if [ "$(uname)" = "Darwin" ]; then
  script -q /dev/null docker model pull "$MODEL" >"$LOG" 2>&1 </dev/null &
else
  script -qec "docker model pull $MODEL" /dev/null >"$LOG" 2>&1 </dev/null &
fi
PID=$!
trap 'kill $PID 2>/dev/null; echo; echo "stopped (pull cancelled)"; exit 130' INT

start=$(date +%s); prev=$(size_kb); last_change=$start; prev_msg=
while kill -0 "$PID" 2>/dev/null; do
  sleep "$INTERVAL"
  now=$(date +%s); cur=$(size_kb)
  delta=$((cur - prev)); [ "$delta" -lt 0 ] && delta=0
  rate=$(awk -v d="$delta" -v i="$INTERVAL" 'BEGIN{ printf "%.1f MB/s", d/1024/i }')
  msg=$(last_msg)
  # Progress = the store grew OR the pull's own progress line changed.
  if [ "$cur" -ne "$prev" ] || [ "$msg" != "$prev_msg" ]; then last_change=$now; fi
  idle=$((now - last_change))
  state="downloading"
  if [ "$idle" -ge "$STALL_AFTER" ]; then
    state="STALLED ${idle}s (no new data or progress; may be verifying, or the connection dropped)"
  fi
  printf '%s  +%ss  store %s  %s  %s  | %s\n' "$(date +%T)" "$((now - start))" "$(human "$cur")" "$rate" "$state" "$msg"
  prev=$cur; prev_msg=$msg
done

wait "$PID"; rc=$?
echo "----"
clean_log | tail -3
if [ "$rc" -eq 0 ]; then
  echo "DONE: pull succeeded in $(( $(date +%s) - start ))s"
else
  echo "FAILED: pull exited with code $rc (full log: $LOG)"
fi
exit "$rc"
