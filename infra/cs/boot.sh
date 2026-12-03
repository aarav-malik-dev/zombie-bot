#!/usr/bin/env bash
# Runs on every Codespace start. Installs deps once, prepares optional 2nd bot, starts idle watcher.
# Codespaces secrets are not always in a non-login shell env: load them from the shared file.
SF=/workspaces/.codespaces/shared/.env-secrets
if [ -z "$TELEGRAM_BOT_TOKEN" ] && [ -f "$SF" ]; then
  while IFS='=' read -r k v; do
    case "$k" in GM_*|TELEGRAM_*|HOOK_*|VIDEO_*|GITHUB_REPOSITORY|CTL_PAT|MAIN_ADMIN_ID|BOT_NAME|BOTS_ADMIN_URL|CODESPACE_NAME) v="$(printf %s "$v" | tr -d '"' | base64 -d 2>/dev/null)"; export "$k=$v";; esac
  done < "$SF"
fi
unset TG2_TOKEN HOOK2_URL HOOK2_SECRET
D="$(pwd)"
mkdir -p /workspaces/turbo
if [ -z "$BOOT_RELOADED" ] && [ -n "$CTL_PAT" ] && [ -n "$GITHUB_REPOSITORY" ]; then
  OLD=$(git -C "$D" rev-parse HEAD 2>/dev/null)
  git -C "$D" fetch -q "https://x-access-token:${CTL_PAT}@github.com/${GITHUB_REPOSITORY}.git" main >> /workspaces/turbo/boot.log 2>&1 && git -C "$D" reset -q --hard FETCH_HEAD >> /workspaces/turbo/boot.log 2>&1
  [ "$OLD" != "$(git -C "$D" rev-parse HEAD 2>/dev/null)" ] && BOOT_RELOADED=1 exec bash "$D/infra/cs/boot.sh"
fi
 T=/workspaces/turbo; mkdir -p "$T"; echo "$D" > "$T/dir"
echo "$(date +%T) boot" >> "$T/boot.log"
# tgapi (local Bot API server) must be up after every reboot, else uploads fall back to slow MTProto
sudo docker start tgapi >> "$T/boot.log" 2>&1 || true
command -v ffmpeg >/dev/null || (sudo rm -f /etc/apt/sources.list.d/yarn.list; sudo apt-get update -qq; sudo apt-get install -y -qq ffmpeg) >> "$T/boot.log" 2>&1 < /dev/null &
[ -d "$D/node_modules" ] || (cd "$D" && npm install --no-audit --no-fund >> "$T/npm.log" 2>&1)
if [ -n "$BOTS_ADMIN_URL" ]; then umask 077; printf "export BOTS_ADMIN_URL='%s'\nexport BOTS_ADMIN_BOT_NAME='%s'\n" "$BOTS_ADMIN_URL" "$BOT_NAME" > "$T/bots_admin_env"; umask 022; fi
if [ -n "$TG2_TOKEN" ]; then
  B2=/workspaces/bot2; mkdir -p "$B2"
  for f in bot.ts server.ts package.json tsconfig.json metadata.json; do cp "$D/$f" "$B2/$f"; done
  sed -i 's/3101/3201/g; s/3102/3202/g' "$B2/server.ts" "$B2/bot.ts"
  [ -e "$B2/node_modules" ] || ln -s "$D/node_modules" "$B2/node_modules"
fi
cp "$D/infra/cs/"*.sh "$T/" 2>/dev/null
# Processes started as the codespace user are killed when postStart ends; root-owned ones survive.
( umask 077; { for k in $(compgen -v | grep -E '^(GM_|TELEGRAM_|HOOK|VIDEO_|GITHUB_REPOSITORY$|CTL_PAT$|MAIN_ADMIN_ID$|BOT_NAME|BOTS_ADMIN|CODESPACE_NAME$|IDLE_SECONDS$|MIN_RUN$|TG2_TOKEN$)'); do printf 'export %s=%q\n' "$k" "${!k}"; done; printf 'export PATH=%q HOME=%q\n' "$PATH" "$HOME"; } > "$T/env.sh" )
for n in watch bots-admin-reporter; do
  if pgrep -f "bash $T/$n.sh" >/dev/null; then continue; fi
  sudo -b bash -c ". $T/env.sh; exec bash $T/$n.sh" >> "$T/$n.log" 2>&1 < /dev/null
done
exit 0
