import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import dns from 'dns';
import http from 'http';
import https from 'https';
import { setGlobalDispatcher, Agent as UndiciAgent } from 'undici';
import { spawn, type ChildProcess } from 'child_process';
import dotenv from 'dotenv';

try {
  dns.setDefaultResultOrder('ipv4first');
} catch {}

(http as any).globalAgent = new http.Agent({
  keepAlive: true,
  keepAliveMsecs: 30000,
  maxSockets: 512,
  maxFreeSockets: 128,
  timeout: 30000,
});
(https as any).globalAgent = new https.Agent({
  keepAlive: true,
  keepAliveMsecs: 30000,
  maxSockets: 512,
  maxFreeSockets: 128,
  timeout: 30000,
  rejectUnauthorized: true,
});
try {
  setGlobalDispatcher(
    new UndiciAgent({
      connections: 128,
      pipelining: 1,
      keepAliveTimeout: 120000,
      keepAliveMaxTimeout: 240000,
    })
  );
} catch {}

dotenv.config({ path: path.join(process.cwd(), '.env') });

const ROOT_DIR = process.cwd();
const BOT2_DIR = path.join(ROOT_DIR, 'bizy_video_bot');

interface ManagedBotConfig {
  id: 'bot1' | 'bot2';
  instanceId: string;
  displayName: string;
  cwd: string;
  scriptFile: string;
  internalPort: number;
  downloadDir: string;
  isolatedEnv: boolean;
}

interface ManagedBotRuntime {
  config: ManagedBotConfig;
  child: ChildProcess | null;
  startedAt: number | null;
  restarts: number;
  consecutiveFastCrashes: number;
  consecutiveHealthFails: number;
  disconnectedSinceMs: number | null;
  lastExitCode: number | null;
  lastExitSignal: string | null;
  restartTimer: NodeJS.Timeout | null;
}

const MANAGED_BOTS: ManagedBotConfig[] = [
  {
    id: 'bot1',
    instanceId: 'bot1',
    displayName: (process.env.BOT1_NAME || 'Bot 1 (Main)').trim() || 'Bot 1 (Main)',
    cwd: ROOT_DIR,
    scriptFile: 'bot.ts',
    internalPort: 3101,
    downloadDir: path.join(os.tmpdir(), 'streambridge-downloads-bot1'),
    isolatedEnv: false,
  },
  {
    id: 'bot2',
    instanceId: 'bizy_video_bot',
    displayName: (process.env.BOT2_NAME || 'Bot 2 (Secondary)').trim() || 'Bot 2 (Secondary)',
    cwd: BOT2_DIR,
    scriptFile: 'bot.ts',
    internalPort: 3102,
    downloadDir: path.join(os.tmpdir(), 'streambridge-downloads-bizy_video_bot'),
    isolatedEnv: true,
  },
];

const runtimes = new Map<string, ManagedBotRuntime>();
const observedExternalOrigins = new Set<string>();
const SELF_PING_ENABLED = String(process.env.SELF_PING || '').trim().toLowerCase() === 'true';
let lastKeepAlivePingAt: string | null = null;
let keepAlivePingsTotal = 0;
let isSupervisorShuttingDown = false;

process.on('uncaughtException', (err) => {
  console.error('[Supervisor] Uncaught exception (guarded):', err?.message || String(err));
});
process.on('unhandledRejection', (reason: any) => {
  console.error('[Supervisor] Unhandled rejection (guarded):', reason?.message || String(reason));
});

function resolveTsxExecutable(): { cmd: string; prefixArgs: string[] } {
  const localBin = path.join(ROOT_DIR, 'node_modules', '.bin', process.platform === 'win32' ? 'tsx.cmd' : 'tsx');
  if (fs.existsSync(localBin)) {
    return { cmd: localBin, prefixArgs: [] };
  }
  const tsxCli = path.join(ROOT_DIR, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  if (fs.existsSync(tsxCli)) {
    return { cmd: process.execPath, prefixArgs: [tsxCli] };
  }
  return { cmd: 'npx', prefixArgs: ['tsx'] };
}

function wipeBotTempDir(dirPath: string) {
  try {
    if (!fs.existsSync(dirPath)) {
      fs.mkdirSync(dirPath, { recursive: true });
      return;
    }
    for (const entry of fs.readdirSync(dirPath)) {
      try {
        fs.rmSync(path.join(dirPath, entry), { recursive: true, force: true });
      } catch {
        // ignore individual locked file
      }
    }
  } catch {
    // ignore
  }
}

function buildChildEnv(cfg: ManagedBotConfig): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };

  // Cap each bot's V8 heap at 1.5 GB so dual bots stay strictly OOM-safe on 4 GB hosts
  const existingNodeOpts = String(env.NODE_OPTIONS || '').trim();
  if (!existingNodeOpts.includes('--max-old-space-size')) {
    env.NODE_OPTIONS = `${existingNodeOpts} --max-old-space-size=1536`.trim();
  }

  env.BOT_INSTANCE_ID = cfg.instanceId;
  env.BOT_DISPLAY_NAME = cfg.displayName;
  env.BOT_INTERNAL_PORT = String(cfg.internalPort);
  env.BOT_DOWNLOAD_DIR = cfg.downloadDir;

  if (cfg.isolatedEnv) {
    // CRITICAL ISOLATION: Strip Bot 1's tokens & MTProto sessions so Bot 2 NEVER shares or syncs with Bot 1
    delete env.TELEGRAM_BOT_TOKEN;
    delete env.TELEGRAM_BOT_TOKEN_1;
    delete env.TELEGRAM_STRING_SESSION;
    delete env.EXTRA_TELEGRAM_API_ID;
    delete env.EXTRA_TELEGRAM_API_HASH;
    delete env.EXTRA_TELEGRAM_STRING_SESSION;
    delete env.TELEGRAM_CHAT_ID;

    // Allow explicit override via BIZY_VIDEO_BOT_TOKEN or TELEGRAM_BOT_TOKEN_2; otherwise Bot 2 loads bizy_video_bot/.env
    const explicitBot2Token = (process.env.BIZY_VIDEO_BOT_TOKEN || process.env.TELEGRAM_BOT_TOKEN_2 || '').trim();
    if (explicitBot2Token) {
      env.BIZY_VIDEO_BOT_TOKEN = explicitBot2Token;
      env.TELEGRAM_BOT_TOKEN = explicitBot2Token;
    }
    if (process.env.TELEGRAM_API_ID_2?.trim()) env.TELEGRAM_API_ID = process.env.TELEGRAM_API_ID_2.trim();
    if (process.env.TELEGRAM_API_HASH_2?.trim()) env.TELEGRAM_API_HASH = process.env.TELEGRAM_API_HASH_2.trim();
    if (process.env.TELEGRAM_STRING_SESSION_2?.trim()) {
      env.TELEGRAM_STRING_SESSION = process.env.TELEGRAM_STRING_SESSION_2.trim();
    }
    if (process.env.MAIN_ADMIN_ID_2?.trim()) {
      env.MAIN_ADMIN_ID = process.env.MAIN_ADMIN_ID_2.trim();
    }
  } else {
    const explicitBot1Token = (process.env.TELEGRAM_BOT_TOKEN || process.env.TELEGRAM_BOT_TOKEN_1 || '').trim();
    if (explicitBot1Token) {
      env.TELEGRAM_BOT_TOKEN = explicitBot1Token;
    }
  }

  return env;
}

function spawnManagedBot(cfg: ManagedBotConfig) {
  if (isSupervisorShuttingDown) return;

  let runtime = runtimes.get(cfg.id);
  if (!runtime) {
    runtime = {
      config: cfg,
      child: null,
      startedAt: null,
      restarts: 0,
      consecutiveFastCrashes: 0,
      consecutiveHealthFails: 0,
      disconnectedSinceMs: null,
      lastExitCode: null,
      lastExitSignal: null,
      restartTimer: null,
    };
    runtimes.set(cfg.id, runtime);
  }
  runtime.consecutiveHealthFails = 0;
  runtime.disconnectedSinceMs = null;

  if (runtime.restartTimer) {
    clearTimeout(runtime.restartTimer);
    runtime.restartTimer = null;
  }

  if (!fs.existsSync(path.join(cfg.cwd, cfg.scriptFile))) {
    console.error(`[Supervisor] Missing bot entrypoint: ${path.join(cfg.cwd, cfg.scriptFile)}`);
    return;
  }

  wipeBotTempDir(cfg.downloadDir);

  const { cmd, prefixArgs } = resolveTsxExecutable();
  const child = spawn(cmd, [...prefixArgs, cfg.scriptFile], {
    cwd: cfg.cwd,
    env: buildChildEnv(cfg),
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  runtime.child = child;
  runtime.startedAt = Date.now();

  const tag = `[${cfg.displayName}]`;
  child.stdout?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf8').trimEnd();
    if (text) {
      for (const line of text.split('\n')) {
        console.log(`${tag} ${line}`);
      }
    }
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf8').trimEnd();
    if (text) {
      for (const line of text.split('\n')) {
        console.error(`${tag} ${line}`);
      }
    }
  });

  child.on('exit', (code, signal) => {
    if (!runtime) return;
    const ranForMs = runtime.startedAt ? Date.now() - runtime.startedAt : 0;
    runtime.child = null;
    runtime.lastExitCode = code;
    runtime.lastExitSignal = signal;

    if (isSupervisorShuttingDown) return;

    runtime.restarts++;
    if (ranForMs > 60_000) {
      runtime.consecutiveFastCrashes = 0;
    } else {
      runtime.consecutiveFastCrashes++;
    }
    const backoffMs = Math.min(20_000, 2500 * Math.pow(2, Math.max(0, runtime.consecutiveFastCrashes - 1)));
    console.warn(
      `[Supervisor] ${cfg.displayName} exited (code=${code}, signal=${signal}). Cleaning its temp folder & restarting in ${(backoffMs / 1000).toFixed(1)}s...`
    );
    wipeBotTempDir(cfg.downloadDir);
    runtime.restartTimer = setTimeout(() => {
      spawnManagedBot(cfg);
    }, backoffMs);
  });

  child.on('error', (err) => {
    console.error(`[Supervisor] Failed to spawn ${cfg.displayName}:`, err?.message || err);
  });
}

async function fetchBotInternalStatus(cfg: ManagedBotConfig): Promise<any> {
  const runtime = runtimes.get(cfg.id);
  const baseMeta = {
    id: cfg.id,
    instanceId: cfg.instanceId,
    botName: cfg.displayName,
    folder: cfg.id === 'bot1' ? '/' : '/bizy_video_bot',
    tempDir: cfg.downloadDir,
    processAlive: Boolean(runtime?.child && !runtime.child.killed),
    pid: runtime?.child?.pid || null,
    restarts: runtime?.restarts || 0,
  };

  try {
    const res = await fetch(`http://127.0.0.1:${cfg.internalPort}/api/status`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      return { ...baseMeta, ok: false, botConnected: false, statusError: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as Record<string, any>;
    return { ...baseMeta, ...data, ok: true };
  } catch (err: any) {
    return {
      ...baseMeta,
      ok: false,
      botConnected: false,
      pollingActive: false,
      statusError: err?.message || 'Starting up...',
    };
  }
}

let cachedStatusPayload: { data: any; expiresAt: number } | null = null;
let inFlightStatusPromise: Promise<any> | null = null;

function restartManagedBot(cfg: ManagedBotConfig): { ok: boolean; message: string } {
  const runtime = runtimes.get(cfg.id);
  cachedStatusPayload = null;
  if (runtime?.restartTimer) {
    clearTimeout(runtime.restartTimer);
    runtime.restartTimer = null;
  }
  if (runtime?.child && !runtime.child.killed) {
    runtime.consecutiveFastCrashes = 0;
    try {
      runtime.child.kill('SIGTERM');
    } catch {}
    return { ok: true, message: `Restarting ${cfg.displayName}...` };
  }
  spawnManagedBot(cfg);
  return { ok: true, message: `Starting ${cfg.displayName}...` };
}

async function buildAggregatedStatusPayload(forceFresh = false) {
  const now = Date.now();
  if (!forceFresh && cachedStatusPayload && now < cachedStatusPayload.expiresAt) {
    return cachedStatusPayload.data;
  }
  if (inFlightStatusPromise) {
    return inFlightStatusPromise;
  }

  inFlightStatusPromise = (async () => {
    const [bot1, bot2] = await Promise.all([
      fetchBotInternalStatus(MANAGED_BOTS[0]),
      fetchBotInternalStatus(MANAGED_BOTS[1]),
    ]);
    const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
    const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
    const supervisorRssMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1));
    const activeBotsCount = [bot1, bot2].filter((b) => Boolean(b.botConnected)).length;
    const totalSpeedMbps = Number(
      [bot1, bot2]
        .flatMap((b) => (Array.isArray(b?.activeDownloads) ? b.activeDownloads : []))
        .reduce((acc, j) => acc + (Number(j?.speedMbps) || 0), 0)
        .toFixed(2)
    );

    const payload = {
      ok: true,
      service: 'dual-telegram-bot-supervisor',
      isolation: 'strict-process-folder-temp-isolation',
      activeBotsCount,
      totalBotsCount: 2,
      totalSpeedMbps,
      server: {
        cpus: os.cpus().length,
        totalMemMb,
        freeMemMb,
        supervisorRssMb,
        uptimeSec: Math.floor(process.uptime()),
        keepAliveActive: SELF_PING_ENABLED,
        selfPingEnabled: SELF_PING_ENABLED,
        keepAlivePingsTotal,
        lastKeepAlivePingAt,
      },
      bots: {
        bot1,
        bot2,
      },
      timestamp: new Date().toISOString(),
    };
    cachedStatusPayload = { data: payload, expiresAt: Date.now() + 650 };
    return payload;
  })().finally(() => {
    inFlightStatusPromise = null;
  });

  return inFlightStatusPromise;
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderBotCardHtml(b: any): string {
  const botId = b?.id === 'bot2' ? 'bot2' : 'bot1';
  const connected = Boolean(b?.botConnected);
  const alive = Boolean(b?.processAlive);
  const hasToken = Boolean(b?.tokenConfigured);
  const badgeClass = connected ? 'on' : alive ? 'wait' : 'off';
  const badgeText = connected
    ? b.pollingStandby
      ? 'ACTIVE · CONNECTED'
      : 'ACTIVE · ONLINE'
    : alive
    ? hasToken
      ? 'CONNECTING...'
      : 'WAITING FOR TOKEN'
    : 'OFFLINE';

  const eng = b?.engineConfig || {};
  const temp = b?.tempStorage || { usedMb: 0, fileCount: 0 };
  const clean = b?.cleanupStats || { totalFreedMb: 0, totalDeletedFiles: 0 };
  const q = b?.queueStats || { active: 0, queued: 0, completed: 0 };
  const jobs = Array.isArray(b?.activeDownloads) ? b.activeDownloads : [];
  const logs = Array.isArray(b?.recentLogs) ? b.recentLogs.slice(0, 4) : [];

  const jobsHtml =
    jobs.length === 0
      ? '<div style="font-size:12px;color:#64748b;">Idle — ready for instant video downloads</div>'
      : jobs
          .map((j: any) => {
            const pct = Math.min(100, Math.max(0, Number(j.progressPercent) || 0));
            return (
              '<div class="job-item">' +
              `<div class="job-top"><strong>${escapeHtml(j.title)}</strong><span class="mono">${escapeHtml(j.status)} · ${escapeHtml(j.speedMbps)} MB/s · ${pct}%</span></div>` +
              `<div class="bar"><div style="width:${pct}%"></div></div>` +
              '</div>'
            );
          })
          .join('');

  const logsHtml =
    logs.length === 0
      ? '<div class="log-empty">No recent events yet</div>'
      : logs
          .map(
            (l: any) =>
              `<div class="log-line"><span class="log-tag">${escapeHtml(l.direction)}</span><span>${escapeHtml(l.summary)}</span></div>`
          )
          .join('');

  const handleLabel = b?.botUsername
    ? `@${escapeHtml(b.botUsername)}`
    : !hasToken && alive
    ? 'Ready for new bot token'
    : 'Connecting to Telegram...';
  const standbySub = connected && b?.pollingStandby ? ' · Sync Standby' : '';
  const errNote =
    !connected && b?.lastError
      ? `<div style="font-size:11px;color:#fbbf24;margin-top:4px;">${escapeHtml(b.lastError)}</div>`
      : '';

  const mtprotoText = b?.mtprotoConfigured
    ? `${(b?.mtprotoActiveSockets?.total ?? 0) > 0 ? 'Active' : 'Standby'} · 2GB Clean DC Tunnel (${escapeHtml(b?.mtprotoActiveSockets?.total ?? 0)}/${escapeHtml(eng.mtprotoSocketsPerClient || 1)})`
    : 'Bot API <=50 MB (add API ID/Hash for 2GB)';

  const telem = b?.speedTelemetry || {};
  const peakDown = Number(telem.peakDownloadMbps || 0);
  const peakUp = Number(telem.peakUploadMbps || 0);
  const peakText = `${peakDown}↓ / ${peakUp}↑ MB/s`;

  const st = b?.lastSpeedTest || null;
  const speedTestText = st
    ? [
        st.download?.ok
          ? `↓ ${escapeHtml(st.download.mbps)} MB/s (${escapeHtml(st.download.megabytes)} MB / ${escapeHtml(st.download.seconds)}s)`
          : `↓ Fail`,
        st.upload
          ? st.upload.ok
            ? `↑ ${escapeHtml(st.upload.method || 'Bot API')}: ${escapeHtml(st.upload.mbps)} MB/s (${escapeHtml(st.upload.megabytes)} MB / ${escapeHtml(st.upload.seconds)}s)`
            : `↑ ${escapeHtml(st.upload.method || 'Bot API')}: ${escapeHtml(st.upload.error || 'Fail')}`
          : '↑ Not run yet',
        st.userbotUpload
          ? st.userbotUpload.ok
            ? `↑ ${escapeHtml(st.userbotUpload.method)}: ${escapeHtml(st.userbotUpload.mbps)} MB/s (${escapeHtml(st.userbotUpload.megabytes)} MB / ${escapeHtml(st.userbotUpload.seconds)}s)`
            : `↑ ${escapeHtml(st.userbotUpload.method)}: ${escapeHtml(st.userbotUpload.error || 'Fail')}`
          : null,
      ]
        .filter(Boolean)
        .join(' · ')
    : 'Running startup download test...';

  const selfPingText = b?.selfPingEnabled || SELF_PING_ENABLED ? 'ON (45s)' : 'OFF (use /healthz cron)';
  const selfPingColor = b?.selfPingEnabled || SELF_PING_ENABLED ? '#4ade80' : '#94a3b8';

  const txtRoute = botId === 'bot2' ? '/download/Bot2_A2Z.txt' : '/download/Bot1_A2Z.txt';
  const txtLabel = botId === 'bot2' ? 'Bot2_A2Z.txt' : 'Bot1_A2Z.txt';

  return (
    `<div class="card" data-bot-id="${botId}">` +
    '<div class="card-head">' +
    '<div>' +
    `<div class="title">${escapeHtml(b?.botName || b?.instanceId || 'Bot')}</div>` +
    `<div class="handle">${handleLabel} · ${escapeHtml(b?.folder || '/')}${standbySub}</div>` +
    errNote +
    '</div>' +
    `<div class="tag ${badgeClass}"><span class="dot"></span>${badgeText}</div>` +
    '</div>' +
    '<div class="card-controls">' +
    `<button type="button" class="ctrl-btn speed" onclick="botAction('${botId}','speedtest',this)">⚡ Speed Test</button>` +
    `<button type="button" class="ctrl-btn" onclick="botAction('${botId}','restart',this)">↻ Restart</button>` +
    `<button type="button" class="ctrl-btn" onclick="botAction('${botId}','clear-temp',this)">🧹 Clear Temp</button>` +
    `<button type="button" class="ctrl-btn warn" onclick="botAction('${botId}','cancel-jobs',this)">⏹ Stop Jobs</button>` +
    '</div>' +
    '<div class="rows">' +
    `<div class="row"><span>HTTP/2 Stream Engine</span><span class="mono">Adaptive ${escapeHtml(eng.hlsMinWorkers ?? 6)}–${escapeHtml(eng.hlsMaxBoostWorkers ?? 64)} HLS · ${escapeHtml(eng.directRangeWorkers ?? 24)} Direct</span></div>` +
    `<div class="row"><span>Upload Tunnel</span><span class="mono">${mtprotoText} · max ${escapeHtml(eng.mtprotoPipelineWorkers ?? 16)} workers</span></div>` +
    `<div class="row"><span>Measured Speed Test</span><span class="mono" style="color:#38bdf8;">${speedTestText}</span></div>` +
    `<div class="row"><span>Measured Peak Speed</span><span class="mono" style="color:#38bdf8;">${peakText}</span></div>` +
    `<div class="row"><span>Self-Ping Loop</span><span class="mono" style="color:${selfPingColor};">${selfPingText}</span></div>` +
    `<div class="row"><span>Temp Disk Used</span><span class="mono">${escapeHtml(temp.usedMb)} MB (${escapeHtml(temp.fileCount)} files)</span></div>` +
    `<div class="row"><span>Auto-Cleaned Total</span><span class="mono">${escapeHtml(clean.totalFreedMb)} MB (${escapeHtml(clean.totalDeletedFiles)} deleted)</span></div>` +
    `<div class="row"><span>Process RAM (RSS)</span><span class="mono">${escapeHtml(b?.memoryRssMb ?? '—')} MB</span></div>` +
    `<div class="row"><span>Queue</span><span class="mono">Active ${escapeHtml(q.active)} · Queued ${escapeHtml(q.queued)} · Done ${escapeHtml(q.completed)}</span></div>` +
    `<div class="row"><span>Full A2Z Source (.txt)</span><span class="mono"><a class="inline-dl" href="${txtRoute}" download="${txtLabel}">⬇ ${txtLabel}</a> · <a class="inline-dl" href="${txtRoute}?view=1" target="_blank" rel="noopener">Raw</a></span></div>` +
    '</div>' +
    `<div class="jobs"><h3>Active Transfers</h3>${jobsHtml}</div>` +
    `<div class="logs"><h3>Recent Activity</h3>${logsHtml}</div>` +
    '</div>'
  );
}

function renderDashboardHtml(initialPayload: Awaited<ReturnType<typeof buildAggregatedStatusPayload>>): string {
  const botsList = [initialPayload.bots.bot1, initialPayload.bots.bot2].filter(Boolean);
  const ssrCardsHtml = botsList.map(renderBotCardHtml).join('');
  const safeInitialJson = JSON.stringify(initialPayload).replace(/</g, '\\u003c');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Dual Telegram Bot Turbo Server</title>
<meta name="description" content="Dual isolated Telegram Video Downloader & 2GB MTProto Turbo Server with real-time bot status and auto-cleanup." />
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #090d16; color: #e2e8f0; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 48px; }
  .top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; border-bottom: 1px solid #1e293b; padding-bottom: 18px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: #f8fafc; }
  .sub { margin-top: 4px; font-size: 13px; color: #94a3b8; }
  .actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .dl-btn { display: inline-flex; align-items: center; gap: 8px; padding: 10px 15px; border-radius: 8px; background: #2563eb; color: #fff; text-decoration: none; font-size: 13px; font-weight: 600; transition: background .15s; border: none; cursor: pointer; }
  .dl-btn:hover { background: #1d4ed8; }
  .dl-btn.alt { background: #0f766e; }
  .dl-btn.alt:hover { background: #115e59; }
  .dl-btn.sec { background: #1e293b; border: 1px solid #334155; }
  .dl-btn.sec:hover { background: #334155; }
  .inline-dl { color: #60a5fa; text-decoration: none; font-weight: 600; }
  .inline-dl:hover { text-decoration: underline; }
  .host-bar { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .metric { background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 14px 16px; }
  .metric .k { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #64748b; }
  .metric .v { margin-top: 6px; font-size: 18px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #f1f5f9; }
  .metric .v.green { color: #4ade80; }
  .metric .v.cyan { color: #38bdf8; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 18px; }
  .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 14px; }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; border-bottom: 1px solid #1e293b; padding-bottom: 12px; }
  .card-controls { display: flex; gap: 8px; flex-wrap: wrap; }
  .ctrl-btn { padding: 6px 10px; border-radius: 6px; background: #1e293b; border: 1px solid #334155; color: #e2e8f0; font-size: 12px; font-weight: 600; cursor: pointer; transition: background .15s, border-color .15s; }
  .ctrl-btn:hover { background: #334155; border-color: #475569; }
  .ctrl-btn.speed { color: #38bdf8; border-color: #0369a1; background: #082f49; }
  .ctrl-btn.speed:hover { background: #0c4a6e; }
  .ctrl-btn.warn { color: #fbbf24; border-color: #78350f; background: #1c1409; }
  .ctrl-btn.warn:hover { background: #451a03; }
  .ctrl-btn:disabled { opacity: .55; cursor: wait; }
  .title { font-size: 16px; font-weight: 700; color: #f8fafc; }
  .handle { font-size: 12px; color: #94a3b8; font-family: ui-monospace, monospace; margin-top: 2px; }
  .tag { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; padding: 5px 10px; border-radius: 6px; letter-spacing: .04em; white-space: nowrap; }
  .tag .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
  .tag.on { background: #052e16; color: #4ade80; border: 1px solid #166534; }
  .tag.on .dot { background: #4ade80; box-shadow: 0 0 8px #4ade80; }
  .tag.wait { background: #422006; color: #facc15; border: 1px solid #854d0e; }
  .tag.wait .dot { background: #facc15; }
  .tag.off { background: #450a0a; color: #f87171; border: 1px solid #991b1b; }
  .tag.off .dot { background: #f87171; }
  .rows { display: flex; flex-direction: column; gap: 8px; font-size: 13px; }
  .row { display: flex; justify-content: space-between; gap: 12px; border-bottom: 1px solid #162033; padding-bottom: 6px; }
  .row span:first-child { color: #94a3b8; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e2e8f0; text-align: right; word-break: break-all; }
  .jobs, .logs { border-top: 1px solid #1e293b; padding-top: 10px; }
  .jobs h3, .logs h3 { margin: 0 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: #94a3b8; }
  .job-item { margin-bottom: 8px; font-size: 12px; }
  .job-top { display: flex; justify-content: space-between; gap: 8px; margin-bottom: 4px; }
  .bar { height: 6px; background: #1e293b; border-radius: 4px; overflow: hidden; }
  .bar > div { height: 100%; background: #38bdf8; transition: width .3s ease; }
  .log-line { display: flex; gap: 8px; font-size: 11px; color: #cbd5e1; padding: 3px 0; border-bottom: 1px solid #131c2e; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .log-tag { color: #38bdf8; flex-shrink: 0; font-weight: 700; }
  .log-empty { font-size: 12px; color: #64748b; }
  .toast { position: fixed; right: 18px; bottom: 18px; background: #0f172a; border: 1px solid #334155; color: #f8fafc; padding: 10px 14px; border-radius: 8px; font-size: 13px; box-shadow: 0 10px 25px rgba(0,0,0,.45); opacity: 0; pointer-events: none; transition: opacity .2s; z-index: 99; }
  .toast.show { opacity: 1; }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>Dual Telegram Bot Turbo Server</h1>
      <div class="sub">2 isolated high-speed HTTP/2 bot instances · Non-blocking polling, lean MTProto 2GB tunnel &amp; instant auto-cleanup</div>
    </div>
    <div class="actions">
      <button type="button" class="dl-btn sec" onclick="refresh(true)">↻ Refresh</button>
      <a class="dl-btn" href="/download/Bot1_A2Z.txt" download="Bot1_A2Z.txt">⬇ Bot 1 A2Z (.txt)</a>
      <a class="dl-btn alt" href="/download/Bot2_A2Z.txt" download="Bot2_A2Z.txt">⬇ Bot 2 A2Z (.txt)</a>
      <a class="dl-btn sec" href="/download/Dual_Bot_A2Z.txt" download="Dual_Bot_A2Z.txt">⬇ Combined (.txt)</a>
    </div>
  </div>

  <div class="host-bar">
    <div class="metric"><div class="k">Active Bots</div><div class="v ${initialPayload.activeBotsCount === initialPayload.totalBotsCount ? 'green' : ''}" id="activeBotsVal">${initialPayload.activeBotsCount} / ${initialPayload.totalBotsCount} ONLINE</div></div>
    <div class="metric"><div class="k">Live Throughput</div><div class="v cyan" id="liveSpeedVal">${initialPayload.totalSpeedMbps || 0} MB/s</div></div>
    <div class="metric"><div class="k">Server CPU</div><div class="v" id="hostCpu">${initialPayload.server.cpus} vCPU</div></div>
    <div class="metric"><div class="k">Free RAM / Total</div><div class="v" id="hostRam">${initialPayload.server.freeMemMb} / ${initialPayload.server.totalMemMb} MB</div></div>
    <div class="metric"><div class="k">Supervisor Uptime</div><div class="v" id="hostUp">${initialPayload.server.uptimeSec}s</div></div>
  </div>

  <div class="grid" id="botsGrid">${ssrCardsHtml}</div>
</div>
<div class="toast" id="toastBox"></div>
<script>
window.__INITIAL_STATUS__ = ${safeInitialJson};
let refreshInFlight = false;
let toastTimer = null;
const lastCardMarkup = {};

function showToast(msg) {
  const el = document.getElementById('toastBox');
  if (!el) return;
  el.textContent = String(msg || '');
  el.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
}

function esc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

function renderBotCard(b) {
  const botId = b && b.id === 'bot2' ? 'bot2' : 'bot1';
  const connected = Boolean(b && b.botConnected);
  const alive = Boolean(b && b.processAlive);
  const hasToken = Boolean(b && b.tokenConfigured);
  const badgeClass = connected ? 'on' : (alive ? 'wait' : 'off');
  const badgeText = connected
    ? (b.pollingStandby ? 'ACTIVE · CONNECTED' : 'ACTIVE · ONLINE')
    : (alive ? (hasToken ? 'CONNECTING...' : 'WAITING FOR TOKEN') : 'OFFLINE');
  const eng = (b && b.engineConfig) || {};
  const temp = (b && b.tempStorage) || { usedMb: 0, fileCount: 0 };
  const clean = (b && b.cleanupStats) || { totalFreedMb: 0, totalDeletedFiles: 0 };
  const q = (b && b.queueStats) || { active: 0, queued: 0, completed: 0 };
  const jobs = Array.isArray(b && b.activeDownloads) ? b.activeDownloads : [];
  const logs = Array.isArray(b && b.recentLogs) ? b.recentLogs.slice(0, 4) : [];
  const jobsHtml = jobs.length === 0
    ? '<div style="font-size:12px;color:#64748b;">Idle — ready for instant video downloads</div>'
    : jobs.map(j =>
        '<div class="job-item">' +
          '<div class="job-top"><strong>' + esc(j.title) + '</strong><span class="mono">' + esc(j.status) + ' · ' + esc(j.speedMbps) + ' MB/s · ' + esc(j.progressPercent) + '%</span></div>' +
          '<div class="bar"><div style="width:' + Math.min(100, Math.max(0, Number(j.progressPercent) || 0)) + '%"></div></div>' +
        '</div>'
      ).join('');
  const logsHtml = logs.length === 0
    ? '<div class="log-empty">No recent events yet</div>'
    : logs.map(l => '<div class="log-line"><span class="log-tag">' + esc(l.direction) + '</span><span>' + esc(l.summary) + '</span></div>').join('');
  const standbySub = connected && b.pollingStandby ? ' · Sync Standby' : '';
  const handleText = b && b.botUsername
    ? '@' + esc(b.botUsername)
    : (!hasToken && alive ? 'Ready for new bot token' : 'Connecting to Telegram...');
  const errNote = (!connected && b && b.lastError)
    ? '<div style="font-size:11px;color:#fbbf24;margin-top:4px;">' + esc(b.lastError) + '</div>'
    : '';
  const mtprotoText = b && b.mtprotoConfigured
    ? (((b.mtprotoActiveSockets && b.mtprotoActiveSockets.total) || 0) > 0 ? 'Active' : 'Standby') + ' · 2GB Clean DC Tunnel (' + esc((b.mtprotoActiveSockets && b.mtprotoActiveSockets.total) ?? 0) + '/' + esc(eng.mtprotoSocketsPerClient || 1) + ')'
    : 'Bot API <=50 MB (add API ID/Hash for 2GB)';

  const telem = (b && b.speedTelemetry) || {};
  const peakText = esc(Number(telem.peakDownloadMbps || 0)) + '↓ / ' + esc(Number(telem.peakUploadMbps || 0)) + '↑ MB/s';

  const st = (b && b.lastSpeedTest) || null;
  let speedTestText = 'Running startup download test...';
  if (st) {
    const parts = [];
    parts.push(
      st.download && st.download.ok
        ? '↓ ' + esc(st.download.mbps) + ' MB/s (' + esc(st.download.megabytes) + ' MB / ' + esc(st.download.seconds) + 's)'
        : '↓ Fail'
    );
    parts.push(
      st.upload
        ? (st.upload.ok
            ? '↑ ' + esc(st.upload.method || 'Bot API') + ': ' + esc(st.upload.mbps) + ' MB/s (' + esc(st.upload.megabytes) + ' MB / ' + esc(st.upload.seconds) + 's)'
            : '↑ ' + esc(st.upload.method || 'Bot API') + ': ' + esc(st.upload.error || 'Fail'))
        : '↑ Not run yet'
    );
    if (st.userbotUpload) {
      parts.push(
        st.userbotUpload.ok
          ? '↑ ' + esc(st.userbotUpload.method) + ': ' + esc(st.userbotUpload.mbps) + ' MB/s (' + esc(st.userbotUpload.megabytes) + ' MB / ' + esc(st.userbotUpload.seconds) + 's)'
          : '↑ ' + esc(st.userbotUpload.method) + ': ' + esc(st.userbotUpload.error || 'Fail')
      );
    }
    speedTestText = parts.join(' · ');
  }
  const spOn = Boolean(b && b.selfPingEnabled);
  const selfPingText = spOn ? 'ON (45s)' : 'OFF (use /healthz cron)';
  const selfPingColor = spOn ? '#4ade80' : '#94a3b8';

  const txtRoute = botId === 'bot2' ? '/download/Bot2_A2Z.txt' : '/download/Bot1_A2Z.txt';
  const txtLabel = botId === 'bot2' ? 'Bot2_A2Z.txt' : 'Bot1_A2Z.txt';

  return '<div class="card-head">' +
      '<div>' +
        '<div class="title">' + esc((b && (b.botName || b.instanceId)) || 'Bot') + '</div>' +
        '<div class="handle">' + handleText + ' · ' + esc((b && b.folder) || '/') + standbySub + '</div>' +
        errNote +
      '</div>' +
      '<div class="tag ' + badgeClass + '"><span class="dot"></span>' + badgeText + '</div>' +
    '</div>' +
    '<div class="card-controls">' +
      '<button type="button" class="ctrl-btn speed" onclick="botAction(\\'' + botId + '\\',\\'speedtest\\',this)">⚡ Speed Test</button>' +
      '<button type="button" class="ctrl-btn" onclick="botAction(\\'' + botId + '\\',\\'restart\\',this)">↻ Restart</button>' +
      '<button type="button" class="ctrl-btn" onclick="botAction(\\'' + botId + '\\',\\'clear-temp\\',this)">🧹 Clear Temp</button>' +
      '<button type="button" class="ctrl-btn warn" onclick="botAction(\\'' + botId + '\\',\\'cancel-jobs\\',this)">⏹ Stop Jobs</button>' +
    '</div>' +
    '<div class="rows">' +
      '<div class="row"><span>HTTP/2 Stream Engine</span><span class="mono">Adaptive ' + esc(eng.hlsMinWorkers ?? 6) + '–' + esc(eng.hlsMaxBoostWorkers ?? 64) + ' HLS · ' + esc(eng.directRangeWorkers ?? 24) + ' Direct</span></div>' +
      '<div class="row"><span>Upload Tunnel</span><span class="mono">' + mtprotoText + ' · max ' + esc(eng.mtprotoPipelineWorkers ?? 16) + ' workers</span></div>' +
      '<div class="row"><span>Measured Speed Test</span><span class="mono" style="color:#38bdf8;">' + speedTestText + '</span></div>' +
      '<div class="row"><span>Measured Peak Speed</span><span class="mono" style="color:#38bdf8;">' + peakText + '</span></div>' +
      '<div class="row"><span>Self-Ping Loop</span><span class="mono" style="color:' + selfPingColor + ';">' + selfPingText + '</span></div>' +
      '<div class="row"><span>Temp Disk Used</span><span class="mono">' + esc(temp.usedMb) + ' MB (' + esc(temp.fileCount) + ' files)</span></div>' +
      '<div class="row"><span>Auto-Cleaned Total</span><span class="mono">' + esc(clean.totalFreedMb) + ' MB (' + esc(clean.totalDeletedFiles) + ' deleted)</span></div>' +
      '<div class="row"><span>Process RAM (RSS)</span><span class="mono">' + esc((b && b.memoryRssMb) ?? '—') + ' MB</span></div>' +
      '<div class="row"><span>Queue</span><span class="mono">Active ' + esc(q.active) + ' · Queued ' + esc(q.queued) + ' · Done ' + esc(q.completed) + '</span></div>' +
      '<div class="row"><span>Full A2Z Source (.txt)</span><span class="mono"><a class="inline-dl" href="' + txtRoute + '" download="' + txtLabel + '">⬇ ' + txtLabel + '</a> · <a class="inline-dl" href="' + txtRoute + '?view=1" target="_blank" rel="noopener">Raw</a></span></div>' +
    '</div>' +
    '<div class="jobs"><h3>Active Transfers</h3>' + jobsHtml + '</div>' +
    '<div class="logs"><h3>Recent Activity</h3>' + logsHtml + '</div>';
}

function applyStatus(d) {
  if (!d || !d.bots) return;
  const bots = [d.bots.bot1, d.bots.bot2].filter(Boolean);
  const activeCount = bots.filter(b => Boolean(b && b.botConnected)).length;
  const abEl = document.getElementById('activeBotsVal');
  if (abEl) {
    abEl.textContent = activeCount + ' / ' + bots.length + ' ONLINE';
    abEl.className = activeCount === bots.length ? 'v green' : 'v';
  }
  const spEl = document.getElementById('liveSpeedVal');
  if (spEl) spEl.textContent = (d.totalSpeedMbps ?? 0) + ' MB/s';
  const cpuEl = document.getElementById('hostCpu');
  if (cpuEl && d.server) cpuEl.textContent = (d.server.cpus || '—') + ' vCPU';
  const ramEl = document.getElementById('hostRam');
  if (ramEl && d.server) ramEl.textContent = (d.server.freeMemMb ?? '—') + ' / ' + (d.server.totalMemMb ?? '—') + ' MB';
  const upEl = document.getElementById('hostUp');
  if (upEl && d.server) upEl.textContent = (d.server.uptimeSec ?? 0) + 's';

  const grid = document.getElementById('botsGrid');
  if (!grid) return;
  for (const b of bots) {
    const botId = b && b.id === 'bot2' ? 'bot2' : 'bot1';
    const html = renderBotCard(b);
    if (lastCardMarkup[botId] === html) continue;
    lastCardMarkup[botId] = html;
    let cardEl = grid.querySelector('[data-bot-id="' + botId + '"]');
    if (!cardEl) {
      cardEl = document.createElement('div');
      cardEl.className = 'card';
      cardEl.setAttribute('data-bot-id', botId);
      grid.appendChild(cardEl);
    }
    cardEl.innerHTML = html;
  }
}

async function botAction(botId, action, btn) {
  if (btn) btn.disabled = true;
  if (action === 'speedtest') {
    showToast('Running real download & upload speed test...');
  }
  try {
    const r = await fetch('/api/bots/' + encodeURIComponent(botId) + '/' + encodeURIComponent(action), {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
    });
    const data = await r.json().catch(() => ({}));
    if (r.ok && data.ok) {
      showToast(data.message || (botId.toUpperCase() + ' ' + action + ' done'));
      setTimeout(() => refresh(true), 400);
    } else {
      showToast(data.error || 'Action failed');
    }
  } catch {
    showToast('Network error while contacting server');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function refresh(force) {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const r = await fetch('/api/status' + (force ? '?fresh=1' : ''), { credentials: 'include', cache: 'no-store' });
    const ct = r.headers.get('content-type') || '';
    if (!r.ok || !ct.includes('application/json')) return;
    const d = await r.json();
    applyStatus(d);
  } catch {} finally {
    refreshInFlight = false;
  }
}
setInterval(() => refresh(false), 2000);
</script>
</body>
</html>`;
}

function buildSourceCodeBundle(target: 'all' | 'bot1' | 'bot2' = 'all'): string {
  const commonConfigFiles = [
    'package.json',
    'tsconfig.json',
    'metadata.json',
    '.env.example',
    '.gitignore',
    'Dockerfile',
    'render.yaml',
    'railway.toml',
    'README.md',
  ];

  const includedFiles: Array<{ srcPath: string; archivePath: string }> =
    target === 'bot1'
      ? [
          { srcPath: 'bot.ts', archivePath: 'bot.ts' },
          { srcPath: 'server.ts', archivePath: 'server.ts' },
          ...commonConfigFiles.map((f) => ({ srcPath: f, archivePath: f })),
        ]
      : target === 'bot2'
      ? [
          { srcPath: 'bizy_video_bot/bot.ts', archivePath: 'bizy_video_bot/bot.ts' },
          { srcPath: 'bizy_video_bot/README.md', archivePath: 'bizy_video_bot/README.md' },
          { srcPath: 'server.ts', archivePath: 'server.ts' },
          ...commonConfigFiles.map((f) => ({ srcPath: f, archivePath: f })),
        ]
      : [
          { srcPath: 'server.ts', archivePath: 'server.ts' },
          { srcPath: 'bot.ts', archivePath: 'bot.ts' },
          { srcPath: 'bizy_video_bot/bot.ts', archivePath: 'bizy_video_bot/bot.ts' },
          { srcPath: 'bizy_video_bot/README.md', archivePath: 'bizy_video_bot/README.md' },
          ...commonConfigFiles.map((f) => ({ srcPath: f, archivePath: f })),
        ];

  const bundleTitle =
    target === 'bot1'
      ? `${MANAGED_BOTS[0].displayName.toUpperCase()} — COMPLETE A-TO-Z STANDALONE SOURCE ARCHIVE (.TXT)`
      : target === 'bot2'
      ? `${MANAGED_BOTS[1].displayName.toUpperCase()} — COMPLETE A-TO-Z STANDALONE SOURCE ARCHIVE (.TXT)`
      : 'DUAL TELEGRAM BOT — COMPLETE A-TO-Z SOURCE CODE BUNDLE (Bot 1 + Bot 2)';

  const manifestEntries: string[] = [];
  const fileBlocks: string[] = [];

  for (const entry of includedFiles) {
    const fullPath = path.join(ROOT_DIR, entry.srcPath);
    if (!fs.existsSync(fullPath)) continue;
    try {
      const content = fs.readFileSync(fullPath, 'utf8');
      const lineCount = content.split('\n').length;
      const byteSize = Buffer.byteLength(content, 'utf8');
      manifestEntries.push(`  - ${entry.archivePath} (${lineCount} lines, ${byteSize} bytes)`);
      fileBlocks.push(`==================== FILE START: ${entry.archivePath} ====================`);
      fileBlocks.push(content.endsWith('\n') ? content : `${content}\n`);
      fileBlocks.push(`==================== FILE END: ${entry.archivePath} ====================`);
      fileBlocks.push('');
    } catch {
      // skip unreadable file
    }
  }

  const lines: string[] = [
    '================================================================================',
    bundleTitle,
    `Generated: ${new Date().toISOString()}`,
    `Included Files (${manifestEntries.length}):`,
    ...manifestEntries,
    'NOTE: .env, bizy_video_bot/.env, and runtime *.json state files are excluded for security.',
    '================================================================================',
    '',
    ...fileBlocks,
  ];

  return lines.join('\n');
}

function shutdownSupervisor(signal: string) {
  if (isSupervisorShuttingDown) return;
  isSupervisorShuttingDown = true;
  console.log(`[Supervisor] Received ${signal}, stopping all managed bots cleanly...`);

  const activeChildren: ChildProcess[] = [];
  for (const rt of runtimes.values()) {
    if (rt.restartTimer) {
      clearTimeout(rt.restartTimer);
      rt.restartTimer = null;
    }
    if (rt.child && !rt.child.killed) {
      activeChildren.push(rt.child);
      try {
        rt.child.kill('SIGTERM');
      } catch {
        // ignore
      }
    }
  }

  if (activeChildren.length === 0) {
    process.exit(0);
  }

  setTimeout(() => {
    for (const child of activeChildren) {
      try {
        if (!child.killed) child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
    process.exit(0);
  }, 2000).unref();
}

process.on('SIGINT', () => shutdownSupervisor('SIGINT'));
process.on('SIGTERM', () => shutdownSupervisor('SIGTERM'));

async function startSupervisorServer() {
  for (const cfg of MANAGED_BOTS) {
    spawnManagedBot(cfg);
  }

  const app = express();
  const kService = String(process.env.K_SERVICE || '');
  const isDevPreview = kService.startsWith('ais-dev-') || process.env.NODE_ENV === 'development';
  const isPublishedCloudRun = kService.startsWith('ais-pre-') || process.env.NODE_ENV === 'production';
  const isHfSpace = Boolean(process.env.SPACE_ID || process.env.SPACE_AUTHOR_NAME);
  const isRailway = Boolean(
    process.env.RAILWAY_ENVIRONMENT ||
      process.env.RAILWAY_PROJECT_ID ||
      process.env.RAILWAY_SERVICE_ID ||
      process.env.RAILWAY_PUBLIC_DOMAIN
  );
  const isExternalPaaS = Boolean(
    isRailway || process.env.RENDER || process.env.RENDER_EXTERNAL_URL || process.env.KOYEB_APP_NAME
  );

  const envPort = Number(process.env.PORT) || (isHfSpace ? 7860 : 3000);
  const PORT = isDevPreview && !isExternalPaaS && !isHfSpace
    ? 3000
    : isHfSpace && !process.env.HF_SPACE_PORT
    ? 7860
    : envPort;

  app.use((req, res, next) => {
    const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    if (rawHost && !/^(127\.0\.0\.1|localhost|0\.0\.0\.0)(:\d+)?$/i.test(rawHost)) {
      const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim().toLowerCase() === 'http' ? 'http' : 'https';
      if (observedExternalOrigins.size < 4) {
        observedExternalOrigins.add(`${proto}://${rawHost}`);
      }
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.get('/favicon.ico', (_req, res) => {
    const candidates = [path.join(ROOT_DIR, 'public', 'favicon.ico'), path.join(ROOT_DIR, 'favicon.ico')];
    for (const p of candidates) {
      if (fs.existsSync(p)) {
        res.sendFile(p);
        return;
      }
    }
    res.status(204).end();
  });

  // Public minimal health check for external cron / uptime monitors (ok + uptime only, no secrets)
  app.get('/healthz', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      ok: true,
      uptimeSec: Math.floor(process.uptime()),
    });
  });

  app.get(['/api/ping', '/api/keepalive', '/keepalive', '/ping'], (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      selfPingEnabled: SELF_PING_ENABLED,
      service: 'dual-telegram-bot-supervisor',
      uptimeSec: Math.floor(process.uptime()),
      keepAlivePingsTotal,
      lastKeepAlivePingAt,
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/bot1/status', async (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const st = await fetchBotInternalStatus(MANAGED_BOTS[0]);
    res.json(st);
  });

  app.get('/api/bot2/status', async (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const st = await fetchBotInternalStatus(MANAGED_BOTS[1]);
    res.json(st);
  });

  const handleAggregatedStatus = async (req: express.Request, res: express.Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    const forceFresh = String(req.query.fresh || '') === '1';
    const payload = await buildAggregatedStatusPayload(forceFresh);
    res.json(payload);
  };

  app.get('/api/status', handleAggregatedStatus);
  app.get('/api/health', handleAggregatedStatus);
  app.get('/health', handleAggregatedStatus);

  // Validated supervisor maintenance actions for the dashboard (same-origin checked, strict botId allowlist)
  app.post('/api/bots/:botId/:action', async (req, res) => {
    const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'same-site' && fetchSite !== 'none') {
      res.status(403).json({ ok: false, error: 'Cross-site request blocked' });
      return;
    }
    const botId = String(req.params.botId || '').trim();
    const action = String(req.params.action || '').trim();
    const cfg = MANAGED_BOTS.find((b) => b.id === botId);
    if (!cfg) {
      res.status(404).json({ ok: false, error: 'Unknown bot id' });
      return;
    }

    if (action === 'restart') {
      const result = restartManagedBot(cfg);
      res.json(result);
      return;
    }

    if (action === 'speedtest') {
      try {
        const internalRes = await fetch(`http://127.0.0.1:${cfg.internalPort}/api/internal/speedtest`, {
          method: 'POST',
          signal: AbortSignal.timeout(95000),
        });
        const data = (await internalRes.json().catch(() => ({}))) as any;
        cachedStatusPayload = null;
        if (!internalRes.ok || !data?.ok) {
          res.status(internalRes.status || 500).json({ ok: false, error: data?.error || `HTTP ${internalRes.status}` });
          return;
        }
        const dl = data.result?.download;
        const ul = data.result?.upload;
        const ub = data.result?.userbotUpload;
        const dlText = dl?.ok ? `↓ ${dl.mbps} MB/s (${dl.megabytes} MB / ${dl.seconds}s)` : '↓ Failed';
        const ulText = ul?.ok
          ? `↑ ${ul.method || 'Bot API'}: ${ul.mbps} MB/s (${ul.megabytes} MB / ${ul.seconds}s)`
          : `↑ ${ul?.method || 'Bot API'}: ${ul?.error || 'Skipped'}`;
        const ubText = ub
          ? ub.ok
            ? ` · ↑ ${ub.method}: ${ub.mbps} MB/s (${ub.megabytes} MB / ${ub.seconds}s)`
            : ` · ↑ ${ub.method}: ${ub.error || 'Failed'}`
          : '';
        res.json({
          ok: true,
          result: data.result,
          message: `${cfg.displayName}: ${dlText} · ${ulText}${ubText}`,
        });
      } catch (err: any) {
        res.status(502).json({ ok: false, error: err?.message || 'Speed test timed out or bot unreachable' });
      }
      return;
    }

    if (action === 'clear-temp' || action === 'cancel-jobs') {
      try {
        const internalRes = await fetch(`http://127.0.0.1:${cfg.internalPort}/api/internal/${action}`, {
          method: 'POST',
          signal: AbortSignal.timeout(4000),
        });
        const data = (await internalRes.json().catch(() => ({}))) as any;
        cachedStatusPayload = null;
        if (!internalRes.ok) {
          res.status(internalRes.status).json({ ok: false, error: data?.error || `HTTP ${internalRes.status}` });
          return;
        }
        const message =
          action === 'clear-temp'
            ? `${cfg.displayName}: cleared ${data.deletedFiles ?? 0} temp file(s) (${data.freedMb ?? 0} MB freed)`
            : `${cfg.displayName}: stopped ${data.cancelled ?? 0} active/queued job(s)`;
        res.json({ ok: true, ...data, message });
      } catch (err: any) {
        if (action === 'clear-temp') {
          wipeBotTempDir(cfg.downloadDir);
          res.json({ ok: true, message: `${cfg.displayName}: temp folder cleaned` });
          return;
        }
        res.status(502).json({ ok: false, error: err?.message || 'Bot process unreachable' });
      }
      return;
    }

    res.status(400).json({ ok: false, error: 'Unsupported action' });
  });

  const sendBundleResponse = (
    req: express.Request,
    res: express.Response,
    target: 'all' | 'bot1' | 'bot2',
    filename: string
  ) => {
    const bundle = buildSourceCodeBundle(target);
    const inlineView = String(req.query.view || '') === '1';
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `${inlineView ? 'inline' : 'attachment'}; filename="${filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(bundle);
  };

  app.get(
    ['/download/Dual_Bot_A2Z.txt', '/download/dual_bot.txt', '/api/download/Dual_Bot_A2Z.txt'],
    (req, res) => sendBundleResponse(req, res, 'all', 'Dual_Bot_A2Z.txt')
  );
  app.get(
    ['/download/Bot1_A2Z.txt', '/download/bot1.txt', '/api/download/bot1.txt'],
    (req, res) => sendBundleResponse(req, res, 'bot1', 'Bot1_A2Z.txt')
  );
  app.get(
    ['/download/Bot2_A2Z.txt', '/download/bot2.txt', '/api/download/bot2.txt'],
    (req, res) => sendBundleResponse(req, res, 'bot2', 'Bot2_A2Z.txt')
  );

  const handleDashboardPage = async (_req: express.Request, res: express.Response) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    const payload = await buildAggregatedStatusPayload();
    res.send(renderDashboardHtml(payload));
  };

  app.get('/', handleDashboardPage);
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) {
      next();
      return;
    }
    void handleDashboardPage(req, res);
  });

  const primaryServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[Supervisor] Dual Telegram Bot Server running on http://0.0.0.0:${PORT}`);
    console.log(`[Supervisor] ${MANAGED_BOTS[0].displayName} internal port 3101 | ${MANAGED_BOTS[1].displayName} internal port 3102`);
  });
  primaryServer.keepAliveTimeout = 65000;
  primaryServer.headersTimeout = 66000;
  primaryServer.on('error', (err: any) => {
    console.error(`[Supervisor] Primary port ${PORT} error:`, err?.message || err);
  });

  // Published Cloud Run safety net: if primary bound to 8080, also bind 3000 (and vice-versa in prod)
  // so Published & Preview reverse proxies ALWAYS hit the exact same live dashboard!
  if (isPublishedCloudRun && !isExternalPaaS && !isHfSpace) {
    const companionPort = PORT === 8080 ? 3000 : PORT === 3000 ? 8080 : 0;
    if (companionPort > 0) {
      const companionServer = app.listen(companionPort, '0.0.0.0', () => {
        console.log(`[Supervisor] Published companion listener ready on http://0.0.0.0:${companionPort}`);
      });
      companionServer.keepAliveTimeout = 65000;
      companionServer.headersTimeout = 66000;
      companionServer.on('error', () => {
        // Silently ignore EADDRINUSE when platform Nginx proxy already owns port 8080
      });
    }
  }

  const readConfiguredAppUrls = (): string[] => {
    const urls: string[] = [];
    for (const cfgPath of [path.join(ROOT_DIR, 'bot-config.json'), path.join(BOT2_DIR, 'bot-config.json')]) {
      try {
        if (!fs.existsSync(cfgPath)) continue;
        const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as any;
        const dep = String(parsed?.hfCloud?.deployedAppUrl || '').trim();
        if (dep) urls.push(dep);
      } catch {}
    }
    return urls;
  };

  const getSelfPingTargets = (): string[] => {
    const railwayDomain = process.env.RAILWAY_PUBLIC_DOMAIN?.trim();
    const railwayUrl = railwayDomain ? `https://${railwayDomain}` : process.env.RAILWAY_STATIC_URL?.trim();
    const koyebDomain = process.env.KOYEB_PUBLIC_DOMAIN?.trim();
    const koyebUrl = koyebDomain ? `https://${koyebDomain}` : undefined;
    const hfHost = process.env.SPACE_HOST?.trim();
    const hfHostUrl = hfHost ? `https://${hfHost}` : undefined;
    const flyApp = process.env.FLY_APP_NAME?.trim();
    const flyUrl = flyApp ? `https://${flyApp}.fly.dev` : undefined;
    return Array.from(
      new Set(
        [
          `http://127.0.0.1:${PORT}`,
          railwayUrl,
          process.env.RENDER_EXTERNAL_URL?.trim(),
          process.env.HF_SPACE_URL?.trim(),
          hfHostUrl,
          koyebUrl,
          flyUrl,
          process.env.APP_URL?.trim(),
          ...readConfiguredAppUrls(),
          ...Array.from(observedExternalOrigins),
        ].filter(Boolean) as string[]
      )
    );
  };

  // Always-on 4-minute self-ping to the app's own /api/ping
  setInterval(async () => {
    if (isSupervisorShuttingDown) return;
    for (const origin of getSelfPingTargets()) {
      try {
        await fetch(`${origin.replace(/\/$/, '')}/api/ping`, {
          headers: { 'User-Agent': 'StreamBridge-Supervisor-SelfPing/2.0' },
          signal: AbortSignal.timeout(8000),
        });
      } catch {
        // ignore transient ping timeout
      }
    }
    keepAlivePingsTotal++;
    lastKeepAlivePingAt = new Date().toISOString();
  }, 4 * 60 * 1000).unref();

  // Optional fast Supervisor Self-Ping every 45s — OFF by default; enable with SELF_PING=true
  if (SELF_PING_ENABLED) {
    console.log('[Supervisor] SELF_PING=true enabled (45s self-ping active).');
    setInterval(async () => {
      if (isSupervisorShuttingDown) return;
      for (const origin of getSelfPingTargets()) {
        try {
          await fetch(`${origin.replace(/\/$/, '')}/healthz`, {
            headers: { 'User-Agent': 'StreamBridge-Supervisor-SelfPing/2.0' },
            signal: AbortSignal.timeout(8000),
          });
        } catch {
          // ignore transient ping timeout
        }
      }
      keepAlivePingsTotal++;
      lastKeepAlivePingAt = new Date().toISOString();
    }, 45 * 1000).unref();
  }

  // Active Bot Process & Polling Auto-Healer (every 25 seconds)
  setInterval(async () => {
    if (isSupervisorShuttingDown) return;
    for (const cfg of MANAGED_BOTS) {
      const rt = runtimes.get(cfg.id);
      if (!rt || !rt.child || rt.child.killed || !rt.startedAt) continue;
      // Allow 25s startup grace
      if (Date.now() - rt.startedAt < 25000) continue;

      const st = await fetchBotInternalStatus(cfg);
      if (!st.ok) {
        rt.consecutiveHealthFails++;
        if (rt.consecutiveHealthFails >= 5) {
          console.warn(`[KeepAlive] ${cfg.displayName} unresponsive for 5 checks — auto-restarting!`);
          rt.consecutiveHealthFails = 0;
          restartManagedBot(cfg);
        }
        continue;
      }

      rt.consecutiveHealthFails = 0;
      const hasActiveTransfers = Boolean(st?.queueStats?.active > 0);
      const pollingHealthy = Boolean(st.botConnected && (st.pollingActive || st.pollingStandby));
      if (st.tokenConfigured && !pollingHealthy) {
        if (!rt.disconnectedSinceMs) {
          rt.disconnectedSinceMs = Date.now();
        } else {
          // Protect active 2GB downloads/uploads from premature restart unless polling stayed dead >240s
          const maxDowntimeMs = hasActiveTransfers ? 240000 : 90000;
          if (Date.now() - rt.disconnectedSinceMs > maxDowntimeMs) {
            console.warn(`[KeepAlive] ${cfg.displayName} polling stalled >${Math.round(maxDowntimeMs / 1000)}s — auto-healing process!`);
            rt.disconnectedSinceMs = null;
            restartManagedBot(cfg);
          }
        }
      } else {
        rt.disconnectedSinceMs = null;
      }
    }
  }, 25000).unref();
}

startSupervisorServer().catch((err) => {
  console.error('[Supervisor] Fatal error:', err);
  process.exit(1);
});
