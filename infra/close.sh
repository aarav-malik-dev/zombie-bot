#!/usr/bin/env bash
# Entry point for the /close command in bot.ts: closes the bots, hands updates to the wake webhook, stops the Codespace.
T=/workspaces/turbo
[ -f "$T/env.sh" ] && . "$T/env.sh"
# Stop the idle watcher first so it cannot restart the bot (and clear the webhook) while we close.
sudo pkill -f "bash $T/watch.sh" 2>/dev/null || pkill -f "bash $T/watch.sh" 2>/dev/null
exec bash "$T/close.sh" "${1:-close}"
