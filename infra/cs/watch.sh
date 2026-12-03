#!/usr/bin/env bash
# Runs the bot(s), closes bots + Codespace after IDLE seconds with no active jobs.
T=/workspaces/turbo; D="$(cat $T/dir)"; B2=/workspaces/bot2
IDLE=${IDLE_SECONDS:-600}; MINRUN=${MIN_RUN:-45}
alive() { for p in $(pgrep -f '^node .*server.ts'); do [ "$(readlink /proc/$p/cwd)" = "$1" ] && return 0; done; return 1; }
startbot() {
  if [ "$1" = "$D" ]; then (cd "$D"; nohup node --experimental-strip-types --no-warnings server.ts >> /tmp/bot.log 2>&1 &)
  else (cd "$B2"; PORT=3001 TELEGRAM_BOT_TOKEN="$TG2_TOKEN" nohup node --experimental-strip-types --no-warnings server.ts >> /tmp/bot2.log 2>&1 &); fi
}
dirs="$D"; [ -n "$TG2_TOKEN" ] && dirs="$D $B2"
active_count() { python3 - "$@" <<'PY'
import json,sys
bad={'completed','failed','paused','cancelled','canceled','done','stopped','skipped'}
n=0
for d in sys.argv[1:]:
    try: j=json.load(open(d+'/jobs-state.json'))
    except Exception: continue
    n+=sum(1 for x in j if str(x.get('status','')).lower() not in bad)
print(n)
PY
}
for d in $dirs; do alive "$d" || startbot "$d"; done
start=$(date +%s); idle_since=""
while true; do
  sleep 10; now=$(date +%s)
  for d in $dirs; do alive "$d" || startbot "$d"; done
  if [ "$(active_count $dirs)" = 0 ]; then [ -z "$idle_since" ] && idle_since=$now; else idle_since=""; fi
  la=$(( $(cat /tmp/last-activity 2>/dev/null || echo 0)/1000 )); [ -n "$idle_since" ] && [ "$la" -gt "$idle_since" ] && idle_since=$la
  if [ -n "$idle_since" ] && [ $((now-idle_since)) -ge "$IDLE" ] && [ $((now-start)) -ge "$MINRUN" ]; then
    echo "[watch] idle, closing $(date)"; bash $T/close.sh idle; exit 0
  fi
done
