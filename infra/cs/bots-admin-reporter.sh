#!/usr/bin/env bash
# Reports this bot's stats to the Master Bot Admin panel every 60s.
# No changes to bot code needed: reads jobs-state.json + process uptime.
T=/workspaces/turbo; D="$(cat /workspaces/turbo/dir)"; cd "$D"
[ -f "$T/bots_admin_env" ] && . "$T/bots_admin_env"
[ -z "$BOTS_ADMIN_URL" ] && { echo "[reporter] no BOTS_ADMIN_URL, exiting"; exit 0; }
NAME="${BOTS_ADMIN_BOT_NAME:-${BOT_NAME:-bot}}"
while true; do
  PID=$(pgrep -f '^node .*server.ts' -o | head -1)
  if [ -n "$PID" ]; then
    ELAPSED=$(ps -o etimes= -p "$PID" 2>/dev/null | tr -d ' ')
    NOW=$(date +%s)
    if [ -n "$ELAPSED" ]; then START=$((NOW-ELAPSED)); else START=$NOW; fi
    VIDS=$(python3 - <<'PY'
import json
try:
    d=json.load(open('jobs-state.json'))
except Exception:
    print(0); raise SystemExit
good={'completed','done'}
print(sum(1 for j in d if str(j.get('status','')).lower() in good))
PY
)
    curl -s -m 10 -X POST "$BOTS_ADMIN_URL" -H 'Content-Type: application/json' \
      -d "{\"bot\":\"${NAME}\",\"videos\":${VIDS:-0},\"started_at\":$START,\"status\":\"running on codespace\"}" >/dev/null
  fi
  sleep 60
done
