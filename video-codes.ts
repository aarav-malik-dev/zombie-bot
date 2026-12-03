// Persistent video code book.
// Every video gets one code the first time it is seen and keeps it forever.
// Position p is free  -> code "p"  (e.g. 37)
// Position p is taken -> code "pA", then "pB", ... (e.g. 37A)
// Books are kept per course, so English and Hindi courses count separately.
import fs from 'fs';
import path from 'path';

export interface VideoCodeEntry {
  code: string; // "37" or "37A"
  num: number; // 37
  suffix: string; // "" or "A"
  title?: string;
  at: string;
}

export interface CourseCodeBook {
  byVideo: Record<string, VideoCodeEntry>; // video identity -> entry
  used: Record<string, string>; // code -> video identity
}

export interface VideoCodeResult extends VideoCodeEntry {
  isNew: boolean; // true only on the call that created the code
}

// Optional free D1 mirror (Cloudflare Worker "video-codes"). Set VIDEO_CODES_URL to
// https://<worker>/c/<key>. The local JSON file stays the cache; the mirror survives a rebuilt Codespace.
function remoteUrl(): string {
  return String(process.env.VIDEO_CODES_URL || '').trim().replace(/\/+$/, '');
}
async function remoteFetch(url: string, init?: RequestInit): Promise<any> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await fetch(url, { ...init, signal: ctl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(t);
  }
}
let pendingPush: Array<Record<string, unknown>> = [];
let pushTimer: ReturnType<typeof setTimeout> | null = null;
async function flushPush(): Promise<void> {
  pushTimer = null;
  const base = remoteUrl();
  if (!base || pendingPush.length === 0) return;
  const batch = pendingPush.splice(0, 200);
  try {
    await remoteFetch(`${base}/put`, { method: 'POST', body: JSON.stringify({ rows: batch }) });
  } catch (err: any) {
    pendingPush = batch.concat(pendingPush); // retry on the next new code
    console.error('[VideoCodes] Mirror push failed:', err?.message || err);
    return;
  }
  if (pendingPush.length) pushTimer = setTimeout(flushPush, 300);
}
function queuePush(course: string, identity: string, e: VideoCodeEntry): void {
  if (!remoteUrl()) return;
  pendingPush.push({ course, identity, code: e.code, num: e.num, suffix: e.suffix, title: e.title, at: e.at });
  if (!pushTimer) pushTimer = setTimeout(flushPush, 700);
}

// Merge the mirror into the local book (remote wins for videos we have not seen),
// then push local-only entries up. Resolves quickly even if the mirror is down.
export let videoCodesReady: Promise<void> = Promise.resolve();
export async function syncVideoCodes(): Promise<void> {
  const base = remoteUrl();
  if (!base) return;
  try {
    const data = await remoteFetch(`${base}/all`);
    const remoteKeys = new Set<string>();
    for (const r of data.rows || []) {
      remoteKeys.add(`${r.course}\u0000${r.identity}`);
      const book = getCodeBook(String(r.course));
      if (book.byVideo[r.identity] || book.used[r.code]) continue;
      book.byVideo[r.identity] = { code: r.code, num: r.num, suffix: r.suffix || '', title: r.title, at: r.at };
      book.used[r.code] = r.identity;
    }
    for (const [course, book] of Object.entries(codeBooks)) {
      for (const [identity, e] of Object.entries(book.byVideo)) {
        if (!remoteKeys.has(`${course}\u0000${identity}`)) queuePush(course, identity, e);
      }
    }
    scheduleSave();
    console.log(`[VideoCodes] Mirror synced (${(data.rows || []).length} rows)`);
  } catch (err: any) {
    console.error('[VideoCodes] Mirror sync failed, using local file only:', err?.message || err);
  }
}

let codeBooks: Record<string, CourseCodeBook> = {};
let loadedFrom = '';
let saveTimer: ReturnType<typeof setTimeout> | null = null;

function defaultPath(): string {
  return path.join(process.cwd(), 'video-codes.json');
}

export function loadVideoCodes(filePath = defaultPath()): void {
  loadedFrom = filePath;
  codeBooks = {};
  try {
    if (fs.existsSync(filePath)) {
      const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      if (parsed && typeof parsed === 'object') codeBooks = parsed;
    }
  } catch (err: any) {
    try {
      fs.copyFileSync(filePath, `${filePath}.corrupt-${Date.now()}`);
    } catch {}
    console.error('[VideoCodes] Failed to load, starting empty:', err?.message || err);
    codeBooks = {};
  }
  videoCodesReady = syncVideoCodes();
}

export function saveVideoCodesNow(): void {
  if (!loadedFrom) loadedFrom = defaultPath();
  try {
    const tmp = `${loadedFrom}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(codeBooks));
    fs.renameSync(tmp, loadedFrom);
  } catch (err: any) {
    console.error('[VideoCodes] Failed to save:', err?.message || err);
  }
}

function scheduleSave(): void {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    saveVideoCodesNow();
  }, 500);
}

export function getCodeBook(courseKey: string): CourseCodeBook {
  if (!loadedFrom) loadVideoCodes();
  let book = codeBooks[courseKey];
  if (!book) {
    book = { byVideo: {}, used: {} };
    codeBooks[courseKey] = book;
  }
  return book;
}

export function isCodeBookEmpty(courseKey: string): boolean {
  return Object.keys(getCodeBook(courseKey).byVideo).length === 0;
}

export function suffixFor(index: number): string {
  // 0 -> A, 25 -> Z, 26 -> AA ...
  let n = index;
  let s = '';
  do {
    s = String.fromCharCode(65 + (n % 26)) + s;
    n = Math.floor(n / 26) - 1;
  } while (n >= 0);
  return s;
}

export function parseCode(code: string): { num: number; suffix: string } {
  const m = String(code || '').match(/^(\d+)([A-Z]*)$/);
  return m ? { num: parseInt(m[1], 10), suffix: m[2] } : { num: 0, suffix: '' };
}

// Assign (or look up) the code for one video.
// legacyNum: the number this video already carried before the code book existed.
export function assignVideoCode(
  courseKey: string,
  identity: string,
  position: number,
  title?: string,
  legacyNum?: number
): VideoCodeResult {
  const book = getCodeBook(courseKey);
  const existing = book.byVideo[identity];
  if (existing) return { ...existing, isNew: false };

  const wanted = legacyNum && legacyNum > 0 ? legacyNum : position;
  let code = String(wanted);
  let suffix = '';
  let i = 0;
  while (book.used[code]) {
    suffix = suffixFor(i++);
    code = `${wanted}${suffix}`;
  }
  const entry: VideoCodeEntry = {
    code,
    num: wanted,
    suffix,
    title,
    at: new Date().toISOString(),
  };
  book.byVideo[identity] = entry;
  book.used[code] = identity;
  scheduleSave();
  queuePush(courseKey, identity, entry);
  return { ...entry, isNew: true };
}

// Code as shown in captions: 037 or 037A
export function formatCode(code: string, pad = 3): string {
  const { num, suffix } = parseCode(code);
  if (!num) return code;
  return `${String(num).padStart(pad, '0')}${suffix}`;
}

// Stable identity for a stream. Prefers the portal video id, falls back to folder + title.
export function videoIdentityFromUrl(
  url: string | undefined,
  folderName?: string,
  title?: string
): string {
  const raw = String(url || '').trim();
  try {
    const u = new URL(raw.replace(/^appx:\/\//i, 'http://'));
    const vId = (u.searchParams.get('videoid') || u.searchParams.get('video_id') || '').trim().toLowerCase();
    if (vId) return `vid::${vId}`;
  } catch {}
  const t = String(title || '').trim().toLowerCase();
  if (t) return `t::${String(folderName || 'general').trim().toLowerCase()}::${t}`;
  return `u::${raw.toLowerCase()}`;
}

// Recover the number a video carried before the code book existed, from completed keys
// like "title::<courseKey>::#37::<title>".
export function buildLegacyNumberIndex(courseKey: string, completedKeys: Iterable<string>): Map<string, number> {
  const out = new Map<string, number>();
  const prefix = `title::${courseKey}::#`;
  for (const k of completedKeys) {
    if (!k.startsWith(prefix)) continue;
    const rest = k.slice(prefix.length);
    const m = rest.match(/^(\d+)::(.*)$/);
    if (!m) continue;
    const t = m[2];
    if (!out.has(t)) out.set(t, parseInt(m[1], 10));
  }
  return out;
}

// ---- Per-bot settings mirror (admins, fixed group, autoscan flags) in the same D1 worker -------------
function kvBot(): string {
  return String(process.env.BOT_NAME || process.env.BOT_DISPLAY_NAME || process.env.BOT_INSTANCE_ID || '').trim();
}
export async function kvGetAll(): Promise<Array<{ k: string; v: string }> | null> {
  const base = remoteUrl();
  const bot = kvBot();
  if (!base || !bot) return null;
  try {
    const data = await remoteFetch(`${base}/kvget?bot=${encodeURIComponent(bot)}`);
    return Array.isArray(data.rows) ? data.rows : [];
  } catch (err: any) {
    console.error('[Mirror] kv read failed:', err?.message || err);
    return null;
  }
}
export async function kvPut(k: string, v: string): Promise<boolean> {
  const base = remoteUrl();
  const bot = kvBot();
  if (!base || !bot) return false;
  try {
    await remoteFetch(`${base}/kvput`, { method: 'POST', body: JSON.stringify({ bot, k, v }) });
    return true;
  } catch (err: any) {
    console.error('[Mirror] kv write failed:', err?.message || err);
    return false;
  }
}
