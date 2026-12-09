import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Response, SidecarApp } from 'sidecar_sdk';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BASE_DIR = process.env.AGY_AUTO_APPROVAL_HOME || join(homedir(), '.agy-auto-approval');
const ALLOWLIST_PATH = join(BASE_DIR, 'allowlist.json');
const LEARNING_PATH = join(BASE_DIR, 'learning.json');
const EVENTS_PATH = join(BASE_DIR, 'logs', 'events.jsonl');
const SNAPSHOTS_DIR = join(BASE_DIR, 'snapshots');
const STATE_DIR = join(BASE_DIR, 'state');
const SESSION_LEARNING_PATH = join(STATE_DIR, 'session_learning.json');
const LS_ENV_PATH = join(STATE_DIR, 'ls_env.json');
const DAEMON_INFO_PATH = join(STATE_DIR, 'daemon.json');
const CLI_EXE = join(BASE_DIR, 'bin', 'agy-auto-approval.exe');
const CLI_PY = join(BASE_DIR, 'src', 'agy_auto_approval.py');

function ensureDirs() {
  for (const d of [BASE_DIR, join(BASE_DIR, 'logs'), STATE_DIR, SNAPSHOTS_DIR]) {
    try { mkdirSync(d, { recursive: true }); } catch {}
  }
}

function readJsonSafe(path, fallback) {
  try {
    if (!existsSync(path)) return fallback;
    return JSON.parse(readFileSync(path, 'utf-8'));
  } catch {
    return fallback;
  }
}

function writeJsonSafe(path, data) {
  ensureDirs();
  writeFileSync(path, JSON.stringify(data, null, 2) + '\n', 'utf-8');
}

function persistLsEnv() {
  if (process.env.ANTIGRAVITY_LS_ADDRESS && process.env.ANTIGRAVITY_CSRF_TOKEN) {
    writeJsonSafe(LS_ENV_PATH, {
      ANTIGRAVITY_LS_ADDRESS: process.env.ANTIGRAVITY_LS_ADDRESS,
      ANTIGRAVITY_CSRF_TOKEN: process.env.ANTIGRAVITY_CSRF_TOKEN,
      ANTIGRAVITY_AGENTAPI_EXE: process.env.ANTIGRAVITY_AGENTAPI_EXE || '',
      updatedAt: new Date().toISOString(),
    });
  }
}

function detectActiveModel(conversationId) {
  if (!conversationId) return '';
  try {
    const p = join(homedir(), '.gemini', 'antigravity', 'brain', conversationId, '.system_generated', 'logs', 'transcript.jsonl');
    if (!existsSync(p)) return '';
    const text = readFileSync(p, 'utf-8');
    const lines = text.split('\n');
    let fallbackWorkerModel = '';
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const entry = JSON.parse(line);
        if (entry.type === 'PLANNER_RESPONSE' && typeof entry.model === 'string' && entry.model) {
          if (!entry.model.toLowerCase().includes('worker')) {
            return entry.model;
          }
          if (!fallbackWorkerModel) {
            fallbackWorkerModel = entry.model;
          }
        }
      } catch {}
    }
    return fallbackWorkerModel;
  } catch {}
  return '';
}

function detectLatestRealSessionId() {
  try {
    if (!existsSync(EVENTS_PATH)) return '';
    const lines = readFileSync(EVENTS_PATH, 'utf-8').split('\n');
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const ev = JSON.parse(line);
        const sid = String(ev?.sessionId || '').trim();
        if (sid && sid !== 'test-conv') return sid;
      } catch {}
    }
  } catch {}
  return '';
}

function computeDecisionCounts(events) {
  const byCall = new Map();
  for (let i = 0; i < events.length; i++) {
    const ev = events[i] || {};
    const key = ev.toolCallId ? `call:${ev.toolCallId}` : `ev:${ev.id ?? i}`;
    const kind = String(ev.kind || '');
    const dec = String(ev.decision || '');
    let bucket = '';
    if (dec === 'deny' || kind === 'blocked') {
      bucket = 'deny';
    } else if (kind.startsWith('manual-') || dec === 'ask' || dec === 'force_ask') {
      bucket = 'ask';
    } else if (dec === 'allow') {
      bucket = 'allow';
    }
    if (bucket) {
      const prev = byCall.get(key);
      if (!prev || bucket === 'deny' || (bucket === 'ask' && prev === 'allow')) {
        byCall.set(key, bucket);
      }
    }
  }
  const counts = { allow: 0, ask: 0, deny: 0 };
  for (const b of byCall.values()) {
    counts[b] += 1;
  }
  return counts;
}

function getEvents(sessionId = '', since = 0, limit = 150) {
  const events = [];
  try {
    if (!existsSync(EVENTS_PATH)) return events;
    const lines = readFileSync(EVENTS_PATH, 'utf-8').split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const ev = JSON.parse(line);
        if (Number.isInteger(ev.id) && ev.id <= since) continue;
        if (sessionId && ev.sessionId && ev.sessionId !== sessionId) continue;
        events.push(ev);
      } catch {}
    }
  } catch {}
  return events.slice(-limit);
}

function getSnapshotsStats(sessionId = '') {
  let count = 0;
  let bytes = 0;
  const files = {};
  try {
    if (!existsSync(SNAPSHOTS_DIR)) return { count, bytes, files };
    for (const name of readdirSync(SNAPSHOTS_DIR)) {
      if (!name.endsWith('.json')) continue;
      const full = join(SNAPSHOTS_DIR, name);
      const data = readJsonSafe(full, null);
      if (!data) continue;
      if (sessionId && String(data.sessionId || '') !== String(sessionId)) continue;
      count += 1;
      try { bytes += statSync(full).size; } catch {}
      const id = name.slice(0, -'.json'.length);
      if (Array.isArray(data.snapshots)) {
        files[id] = data.snapshots.map((s) => String(s?.path || '')).filter(Boolean);
      }
    }
  } catch {}
  return { count, bytes, files };
}

function runCli(args) {
  const useExe = existsSync(CLI_EXE);
  const cmd = useExe ? CLI_EXE : (process.env.AGY_AUTO_APPROVAL_PYTHON || 'python');
  const fullArgs = useExe ? args : ['-X', 'utf8', CLI_PY, ...args];
  const out = execFileSync(cmd, fullArgs, {
    encoding: 'utf-8',
    timeout: 15000,
    windowsHide: true,
  });
  return out.trim() ? JSON.parse(out) : {};
}

function applyRuleMutation(body) {
  const cfg = readJsonSafe(ALLOWLIST_PATH, { version: 3, hardCategories: [], denyKeywords: [], allowRules: [], denyRules: [], trustedPlugins: ['agy-fast'], learning: { enabled: true } });
  const op = String(body.op || '');
  const kind = String(body.kind || '');
  const value = body.value;

  const scalarKeys = new Set([
    'gateMode', 'modelMode', 'turboRiskyBehavior',
    'protectInPlaceEdit', 'protectOverwrite', 'protectCutMove',
    'sessionFileEditThreshold', 'sessionDirEditThreshold',
    'riskyThreshold', 'judgeTimeoutMs',
  ]);

  if (scalarKeys.has(kind)) {
    if (op !== 'set') return { ok: false, error: `${kind} 仅支持 set 操作` };
    cfg[kind] = value;
    const catMap = {
      protectCutMove: 'cut_move',
      protectOverwrite: 'overwrite',
      protectInPlaceEdit: 'in_place_edit',
    };
    if (catMap[kind]) {
      const cats = new Set(Array.isArray(cfg.hardCategories) ? cfg.hardCategories : []);
      if (value) cats.add(catMap[kind]);
      else cats.delete(catMap[kind]);
      cfg.hardCategories = Array.from(cats);
    }
    writeJsonSafe(ALLOWLIST_PATH, cfg);
    return { ok: true, config: cfg };
  }

  if (kind === 'learningEnabled') {
    cfg.learning = cfg.learning || {};
    cfg.learning.enabled = Boolean(value);
    writeJsonSafe(ALLOWLIST_PATH, cfg);
    return { ok: true, config: cfg };
  }

  if (kind === 'learning' && op === 'clear') {
    writeJsonSafe(LEARNING_PATH, { enabled: cfg.learning?.enabled !== false, stats: {}, history: {} });
    return { ok: true };
  }

  if (kind === 'sessionLearning') {
    const sl = readJsonSafe(SESSION_LEARNING_PATH, { version: 1, sessions: {} });
    sl.sessions = sl.sessions && typeof sl.sessions === 'object' ? sl.sessions : {};
    const sid = String(value?.sessionId || '');
    if (op === 'clear') {
      if (sid) {
        delete sl.sessions[sid];
      } else {
        sl.sessions = {};
      }
      writeJsonSafe(SESSION_LEARNING_PATH, sl);
      return { ok: true, sessionLearning: { files: {}, dirs: {}, ops: {} } };
    }
    if (op === 'remove') {
      const bucket = String(value?.bucket || '');
      const key = String(value?.key || '');
      if (sid && sl.sessions[sid] && ['files', 'dirs', 'ops'].includes(bucket) && sl.sessions[sid][bucket]) {
        delete sl.sessions[sid][bucket][key];
        writeJsonSafe(SESSION_LEARNING_PATH, sl);
      }
      return { ok: true, sessionLearning: (sid && sl.sessions[sid]) || { files: {}, dirs: {}, ops: {} } };
    }
    return { ok: false, error: `不支持的 sessionLearning 操作: ${op}` };
  }

  if (kind === 'hardCategories' || kind === 'denyKeywords' || kind === 'trustedPlugins') {
    const arr = Array.isArray(cfg[kind]) ? [...cfg[kind]] : [];
    const str = String(value || '').trim();
    if (!str) return { ok: false, error: '值不能为空' };
    if (op === 'add') {
      if (!arr.includes(str)) arr.push(str);
    } else if (op === 'remove') {
      const idx = arr.indexOf(str);
      if (idx >= 0) arr.splice(idx, 1);
    } else {
      return { ok: false, error: `不支持的操作: ${op}` };
    }
    cfg[kind] = arr;
    if (kind === 'hardCategories') {
      cfg.protectCutMove = arr.includes('cut_move');
      cfg.protectOverwrite = arr.includes('overwrite');
      cfg.protectInPlaceEdit = arr.includes('in_place_edit');
    }
    writeJsonSafe(ALLOWLIST_PATH, cfg);
    return { ok: true, config: cfg };
  }

  if (kind === 'allowRules' || kind === 'denyRules') {
    const arr = Array.isArray(cfg[kind]) ? [...cfg[kind]] : [];
    if (op === 'add') {
      if (!value || typeof value !== 'object' || (!value.tool && !value.contains)) {
        return { ok: false, error: '规则至少需要 tool 或 contains' };
      }
      arr.push(value);
    } else if (op === 'remove') {
      const idx = Number(value?.index);
      if (Number.isInteger(idx) && idx >= 0 && idx < arr.length) arr.splice(idx, 1);
    }
    cfg[kind] = arr;
    writeJsonSafe(ALLOWLIST_PATH, cfg);
    return { ok: true, config: cfg };
  }

  return { ok: false, error: `未知配置项: ${kind}` };
}

ensureDirs();
persistLsEnv();

const app = new SidecarApp();

app.page('/', () => {
  const html = readFileSync(join(__dirname, 'index.html'), 'utf-8');
  return new Response(html, { contentType: 'text/html; charset=utf-8' });
});

app.api('/api/state', (data) => {
  const sessionId = String(data.sessionId || '');
  const since = Number.parseInt(String(data.since || '0'), 10) || 0;
  const allSessions = String(data.allSessions || '') === '1';
  const latestRealSid = detectLatestRealSessionId();
  const effectiveSid = allSessions ? '' : (sessionId || latestRealSid);
  const cfg = readJsonSafe(ALLOWLIST_PATH, {});
  const learning = readJsonSafe(LEARNING_PATH, { enabled: true, stats: {}, history: {} });
  const sl = readJsonSafe(SESSION_LEARNING_PATH, { version: 1, sessions: {} });
  const daemonInfo = readJsonSafe(DAEMON_INFO_PATH, null);
  const events = getEvents(effectiveSid, since, 200);
  const counts = computeDecisionCounts(events);
  const snapStats = getSnapshotsStats(effectiveSid);
  const slTargetSid = effectiveSid || latestRealSid;
  const sessionLearning = (sl?.sessions && slTargetSid && sl.sessions[slTargetSid]) || { files: {}, dirs: {}, ops: {} };
  const modelSid = effectiveSid || latestRealSid || process.env.ANTIGRAVITY_CONVERSATION_ID || '';
  const activeModel = detectActiveModel(modelSid);
  return {
    ok: true,
    config: cfg,
    learning,
    sessionLearning,
    daemon: daemonInfo,
    resolvedSessionId: effectiveSid,
    counts,
    activeModel,
    events,
    snapshots: snapStats,
  };
}, 'GET');

app.api('/api/rules', (data) => {
  return applyRuleMutation(data);
}, 'POST');

app.api('/api/diff', (data) => {
  const eventId = Number.parseInt(String(data.eventId || ''), 10);
  const path = String(data.path || '');
  if (!Number.isInteger(eventId)) return { ok: false, error: 'eventId 无效' };
  try {
    const args = ['diff-json', String(eventId)];
    if (path) args.push(path);
    return runCli(args);
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}, 'GET');

app.api('/api/revert', (data) => {
  const eventId = Number.parseInt(String(data.eventId || ''), 10);
  const path = String(data.path || '');
  if (!Number.isInteger(eventId)) return { ok: false, error: 'eventId 无效' };
  try {
    const args = ['revert', String(eventId)];
    if (path) args.push(path);
    return runCli(args);
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}, 'POST');

app.api('/api/snapshots-clear', (data) => {
  const sessionId = String(data.sessionId || '');
  let removed = 0;
  try {
    if (existsSync(SNAPSHOTS_DIR)) {
      for (const name of readdirSync(SNAPSHOTS_DIR)) {
        if (!name.endsWith('.json')) continue;
        const full = join(SNAPSHOTS_DIR, name);
        if (sessionId) {
          const snap = readJsonSafe(full, null);
          if (!snap || String(snap.sessionId || '') !== sessionId) continue;
        }
        try { rmSync(full, { force: true }); removed += 1; } catch {}
      }
    }
  } catch {}
  return { ok: true, removed };
}, 'POST');

app.api('/api/daemon', (data) => {
  const action = String(data.action || 'status');
  if (!['start', 'status', 'stop', 'reset'].includes(action)) {
    return { ok: false, error: '不支持的 daemon 操作' };
  }
  try {
    return { ok: true, result: runCli(['daemon', action]) };
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}, 'POST');

app.run();
