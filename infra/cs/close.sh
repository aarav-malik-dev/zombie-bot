#!/usr/bin/env bash
# Stop bots, hand Telegram updates to the wake-up webhook, stop this Codespace.
T=/workspaces/turbo; WHY=${1:-manual}
[ -z "$HOOK_URL" ] && { echo "[close] no HOOK_URL, not closing" >> $T/watch.log; exit 1; }
pkill -TERM -f 'node .*server.ts'; sleep 6; pkill -KILL -f 'node .*server.ts'; pkill -KILL -f 'cli.mjs bot.ts' 2>/dev/null
hook() { curl -s -G "https://api.telegram.org/bot$1/setWebhook" --data-urlencode "url=$2" --data-urlencode "secret_token=$3" --data-urlencode "drop_pending_updates=false" --data-urlencode "max_connections=1" >> $T/watch.log; echo >> $T/watch.log; }
hook "$TELEGRAM_BOT_TOKEN" "$HOOK_URL" "$HOOK_SECRET"
[ -n "$TG2_TOKEN" ] && hook "$TG2_TOKEN" "$HOOK2_URL" "$HOOK2_SECRET"
echo "[close] $WHY $(date)" >> $T/watch.log
curl -s -X POST -H "Authorization: Bearer ${CTL_PAT}" -H "Accept: application/vnd.github+json" "https://api.github.com/user/codespaces/${CODESPACE_NAME}/stop" >> $T/watch.log
