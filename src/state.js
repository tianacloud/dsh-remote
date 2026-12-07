import {
  closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync,
  readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { homedir, hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import {
  decodeMasterSecret,
  E2EE_ALGORITHM,
  formatPairingKey,
  normalizePairingKey,
} from '../web-src/e2ee.js';

export const STATE_CONFIG_VERSION = 2;
export const DEFAULT_STUN_URLS = ['stun:stun.cloudflare.com:3478'];

/**
 * Authoritative predicate for whether a remote state object represents a bound,
 * configured host (as opposed to null or an unbound state that only retains local
 * preferences and `lastBound`).
 */
export function isRemoteConfigured(state) {
  return Boolean(state?.function?.url && state?.web?.id && state?.host?.hostId);
}

function normalizeLastBound(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const webId = typeof raw.webId === 'string' ? raw.webId.trim() : '';
  if (!webId) return null;
  return {
    webId,
    webName: typeof raw.webName === 'string' && raw.webName.trim() ? raw.webName.trim() : webId,
    endpoint: typeof raw.endpoint === 'string' ? raw.endpoint.trim() : '',
    unboundAt: typeof raw.unboundAt === 'string' && raw.unboundAt.trim() ? raw.unboundAt.trim() : '',
  };
}

/**
 * Construct a clean unbound state that strips all binding & credential fields
 * (`owner`, `web`, `function`, `e2ee`, `host.registrationKey`, `pendingBind`, `pendingSetup`),
 * disables remote access (`enabled: false`), preserves lightweight local preferences
 * (`host.hostId`, `host.hostName`, `network`), and records non-sensitive `lastBound`
 * metadata when `prevState.web.id` (or prior `lastBound`) exists.
 */
export function buildUnboundState(prevState) {
  const prev = prevState && typeof prevState === 'object' && !Array.isArray(prevState) ? prevState : {};
  const stunUrls = Array.isArray(prev.network?.stunUrls)
    ? prev.network.stunUrls.map((u) => String(u).trim()).filter(Boolean)
    : [...DEFAULT_STUN_URLS];
  const p2pEnabled = prev.network?.p2pEnabled !== undefined ? Boolean(prev.network.p2pEnabled) : true;
  const now = new Date().toISOString();

  let host;
  if (prev.host?.hostId) {
    host = {
      hostId: String(prev.host.hostId),
      hostName: String(prev.host.hostName || prev.host.hostId),
    };
  } else if (prev.host?.hostName) {
    host = {
      hostName: String(prev.host.hostName),
    };
  }

  let lastBound = null;
  if (prev.web?.id) {
    lastBound = {
      webId: String(prev.web.id),
      webName: String(prev.web.name || prev.web.id),
      endpoint: String(prev.web.endpoint || ''),
      unboundAt: now,
    };
  } else {
    lastBound = normalizeLastBound(prev.lastBound);
  }

  return {
    version: STATE_CONFIG_VERSION,
    configVersion: STATE_CONFIG_VERSION,
    enabled: false,
    updatedAt: now,
    ...(host ? { host } : {}),
    network: {
      p2pEnabled,
      stunUrls,
    },
    ...(lastBound ? { lastBound } : {}),
  };
}

const DEPRECATED_PLUGIN_STATE_KEYS = new Set([
  'pluginPolicy',
  'pluginAccessMode',
  'allowedWebPlugins',
  'blockedWebPlugins',
  'pluginAccess',
]);

function stripDeprecatedPluginFields(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const out = {};
  for (const [key, value] of Object.entries(raw)) {
    if (DEPRECATED_PLUGIN_STATE_KEYS.has(key)) continue;
    if (key === 'security' && value && typeof value === 'object' && !Array.isArray(value)) {
      const cleanSecurity = {};
      for (const [sk, sv] of Object.entries(value)) {
        if (!DEPRECATED_PLUGIN_STATE_KEYS.has(sk)) {
          cleanSecurity[sk] = sv;
        }
      }
      if (Object.keys(cleanSecurity).length > 0) {
        out.security = cleanSecurity;
      }
      continue;
    }
    out[key] = value;
  }
  return out;
}

export { formatPairingKey, normalizePairingKey };

export function resolveDshHome() {
  return process.env.DSH_HOME || join(homedir(), '.dsh');
}

export function defaultStateDir() {
  return join(resolveDshHome(), 'tiana-remote');
}

export function defaultStatePath() {
  return join(defaultStateDir(), 'state.json');
}

export function resolveStatePath(filePath) {
  return resolve(filePath || defaultStatePath());
}

export function defaultRuntimePath() {
  return join(defaultStateDir(), 'runtime.json');
}

export function defaultRuntimePathForState(statePath = defaultStatePath()) {
  return join(dirname(resolveStatePath(statePath)), 'runtime.json');
}

export function defaultBridgeLockPath(statePath = defaultStatePath()) {
  return join(dirname(resolveStatePath(statePath)), 'bridge-owner.json');
}

function verifyPrivate(stat, type) {
  if ((type === 'directory' ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) ||
      (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) ||
      (typeof process.getuid === 'function' && stat.uid !== process.getuid())) {
    throw new Error(`DSH remote state ${type} must be private and owned by the current user`);
  }
}

export function loadRemoteStateSnapshot(filePath = defaultStatePath()) {
  let fd;
  try {
    verifyPrivate(lstatSync(dirname(filePath)), 'directory');
    fd = openSync(filePath, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
  try {
    const info = fstatSync(fd);
    verifyPrivate(info, 'file');
    if (info.size > 256 * 1024) throw new Error('DSH remote state file is too large');
    const rawBytes = readFileSync(fd);
    let parsed;
    try { parsed = JSON.parse(rawBytes.toString('utf8')); }
    catch { throw new Error('Invalid DSH remote state file'); }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Invalid DSH remote state file');
    }
    return { state: parsed, rawBytes };
  } finally {
    closeSync(fd);
  }
}

export function loadRemoteState(filePath = defaultStatePath()) {
  return loadRemoteStateSnapshot(filePath)?.state ?? null;
}

/**
 * Format filesystem I/O errors with step name, target path, errno/code, and actionable hints
 * (e.g. Linux tmpfs usrquota EDQUOT errno -122 which Node/libuv otherwise prints as "UNKNOWN: unknown error, write").
 */
export function formatFsStepError(err, { step, targetPath, isTemp = false } = {}) {
  const code = typeof err?.code === 'string' ? err.code : '';
  const errno = typeof err?.errno === 'number' ? err.errno : null;
  const syscall = typeof err?.syscall === 'string' ? err.syscall : '';
  const isQuota = code === 'EDQUOT' || errno === -122 || errno === -69;
  const isNoSpace = code === 'ENOSPC' || errno === -28;
  const isReadOnly = code === 'EROFS' || errno === -30;
  const isPerm = code === 'EACCES' || code === 'EPERM';

  let reason;
  if (isQuota) {
    reason = '磁盘或临时目录配额已耗尽 (EDQUOT)';
  } else if (isNoSpace) {
    reason = '磁盘或临时目录空间不足 (ENOSPC)';
  } else if (isReadOnly) {
    reason = '目标文件系统为只读 (EROFS)';
  } else if (isPerm) {
    reason = `目录或文件权限不足 (${code})`;
  } else {
    reason = err instanceof Error ? err.message : String(err);
  }

  const metaParts = [];
  if (syscall) metaParts.push(`syscall=${syscall}`);
  if (code) metaParts.push(`code=${code}`);
  if (errno !== null) metaParts.push(`errno=${errno}`);
  const metaSuffix = metaParts.length > 0 ? ` [${metaParts.join(', ')}]` : '';

  const targetDir = targetPath ? dirname(targetPath) : '';
  const lines = [
    `步骤失败：${step || '写入文件'}`,
    ...(targetPath ? [`目标路径：${targetPath}`] : []),
    `失败原因：${reason}${metaSuffix}`,
  ];

  if (isQuota || isNoSpace) {
    if (isTemp) {
      lines.push(
        `建议操作：请清理临时目录 "${targetDir || targetPath}"（例如 /tmp 下过期文件），或通过设置环境变量 TMPDIR=<有足够空间的目录> 后重试。`,
      );
    } else {
      lines.push(
        `建议操作：请检查目录 "${targetDir || targetPath}" 所在磁盘的剩余空间或用户配额，释放空间后重试。`,
      );
    }
  } else if (isReadOnly || isPerm) {
    lines.push(`建议操作：请检查目录 "${targetDir || targetPath}" 的读写权限或挂载状态后重试。`);
  }

  const wrapped = new Error(lines.join('\n'), { cause: err });
  if (code) wrapped.code = code;
  if (errno !== null) wrapped.errno = errno;
  if (syscall) wrapped.syscall = syscall;
  if (targetPath) wrapped.path = targetPath;
  if (step) wrapped.step = step;
  return wrapped;
}

export function saveRemoteState(state, filePath = defaultStatePath(), options = {}) {
  const dir = dirname(filePath);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (err) {
    throw formatFsStepError(err, { step: '保存本地远程状态文件 (创建目录)', targetPath: dir });
  }
  verifyPrivate(lstatSync(dir), 'directory');
  const next = options?.preserveUpdatedAt === true && typeof state?.updatedAt === 'string' && state.updatedAt
    ? { ...state, updatedAt: state.updatedAt }
    : state;
  const payload = options?.rawBytes !== undefined
    ? options.rawBytes
    : `${JSON.stringify(next, null, 2)}\n`;
  const tmp = `${filePath}.tmp.${randomBytes(16).toString('hex')}`;
  let fd;
  try {
    fd = openSync(tmp, 'wx', 0o600);
  } catch (err) {
    throw formatFsStepError(err, { step: '保存本地远程状态文件 (创建临时状态文件)', targetPath: tmp });
  }
  try {
    try {
      writeFileSync(fd, payload);
    } catch (err) {
      throw formatFsStepError(err, { step: '保存本地远程状态文件 (写入 state.json)', targetPath: tmp });
    } finally {
      closeSync(fd);
    }
    try {
      renameSync(tmp, filePath);
    } catch (err) {
      throw formatFsStepError(err, { step: '保存本地远程状态文件 (原子替换 state.json)', targetPath: filePath });
    }
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* preserve original error */ }
    throw err;
  }
}

export function removeRemoteState(filePath = defaultStatePath()) {
  let info;
  try {
    verifyPrivate(lstatSync(dirname(filePath)), 'directory');
    info = lstatSync(filePath);
  } catch (err) {
    if (err?.code === 'ENOENT') return false;
    throw err;
  }
  verifyPrivate(info, 'file');
  try {
    unlinkSync(filePath);
    return true;
  } catch (err) {
    if (err?.code === 'ENOENT') return false;
    throw err;
  }
}

/**
 * Lossless v1 -> v2 migration / normalization.
 * Preserves existing hostId, hostSigningKeyPair, e2ee/e2eeKeySeed, tiana/owner/function/web fields,
 * fills v2 network defaults, and silently strips deprecated plugin-filter fields so legacy state files
 * continue working seamlessly without writing deprecated keys back on save.
 */
export function migrateRemoteState(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const stunUrls = Array.isArray(raw.network?.stunUrls)
    ? raw.network.stunUrls.map((u) => String(u).trim()).filter(Boolean)
    : [...DEFAULT_STUN_URLS];
  const p2pEnabled = raw.network?.p2pEnabled !== undefined ? Boolean(raw.network.p2pEnabled) : true;
  const base = stripDeprecatedPluginFields(raw);

  const next = {
    ...base,
    version: STATE_CONFIG_VERSION,
    configVersion: STATE_CONFIG_VERSION,
    enabled: raw.enabled !== undefined ? Boolean(raw.enabled) : true,
    network: {
      p2pEnabled,
      stunUrls,
    },
  };

  if (raw.hostId && !next.host) {
    next.host = {
      hostId: raw.hostId,
      hostName: raw.hostName || raw.hostId,
    };
  }
  if (raw.e2eeKeySeed && !next.e2ee?.secret) {
    try {
      const normalized = normalizePairingKey(raw.e2eeKeySeed);
      next.e2ee = {
        algorithm: E2EE_ALGORITHM,
        secret: normalized,
        fingerprint: e2eeFingerprint(normalized),
        createdAt: raw.updatedAt || new Date().toISOString(),
      };
    } catch {
      // Leave malformed legacy seed intact in e2eeKeySeed for caller to handle.
    }
  }
  const normalizedLastBound = normalizeLastBound(raw.lastBound);
  if (normalizedLastBound) {
    next.lastBound = normalizedLastBound;
  } else {
    delete next.lastBound;
  }
  return next;
}

export function loadNormalizedRemoteState(filePath = defaultStatePath()) {
  const raw = loadRemoteState(filePath);
  if (!raw) return null;
  return migrateRemoteState(raw);
}

export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

const inProcessLocks = new Map();

function ensurePersistentLockFile(lockPath) {
  try {
    const fd = openSync(lockPath, constants.O_CREAT | constants.O_RDWR | (constants.O_NOFOLLOW || 0), 0o600);
    try {
      verifyPrivate(fstatSync(fd), 'file');
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if (err?.code === 'EEXIST') return;
    throw err;
  }
}

const ENTERING_RE = /^entering-(\d+)-([0-9a-f]{32})$/u;
const TICKET_RE = /^ticket-([0-9a-f]{16})-(\d+)-([0-9a-f]{32})$/u;

export async function withStateLock(fn, filePath = defaultStatePath(), { timeoutMs = 10_000 } = {}) {
  const targetPath = resolveStatePath(filePath);
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  verifyPrivate(lstatSync(dir), 'directory');

  const lockPath = `${targetPath}.lock`;
  const claimsDir = `${lockPath}.claims`;
  ensurePersistentLockFile(lockPath);
  mkdirSync(claimsDir, { recursive: true, mode: 0o700 });
  verifyPrivate(lstatSync(claimsDir), 'directory');

  // Serialize concurrent callers within this Node.js process in FIFO order first.
  const prevTail = inProcessLocks.get(lockPath) ?? Promise.resolve();
  let releaseInProcess;
  const myTurn = new Promise((resolve) => { releaseInProcess = resolve; });
  const nextTail = prevTail.then(() => myTurn, () => myTurn);
  inProcessLocks.set(lockPath, nextTail);

  const deadline = Date.now() + timeoutMs;
  await prevTail;

  const idSuffix = `${process.pid}-${randomBytes(16).toString('hex')}`;
  const enteringPath = join(claimsDir, `entering-${idSuffix}`);
  let ticketPath = '';

  try {
    // Lamport Bakery Directory Lock: every attempt uses globally unique filenames, so
    // unlinking a dead PID's file can never affect any live owner even across arbitrary pauses.
    // Phase 1: announce entering before reading max ticket.
    closeSync(openSync(enteringPath, 'wx', 0o600));

    // Phase 2: pick strictly greater ticket number and create unique ticket file.
    let maxTicket = 0n;
    for (const name of readdirSync(claimsDir)) {
      const m = TICKET_RE.exec(name);
      if (m) {
        const ticket = BigInt(`0x${m[1]}`);
        if (ticket > maxTicket) maxTicket = ticket;
      }
    }
    const myTicket = maxTicket + 1n;
    const hex16 = myTicket.toString(16).padStart(16, '0');
    const ticketName = `ticket-${hex16}-${idSuffix}`;
    ticketPath = join(claimsDir, ticketName);
    closeSync(openSync(ticketPath, 'wx', 0o600));

    // Phase 3: clear entering marker now that our ticket is published.
    try { unlinkSync(enteringPath); } catch { /* ignore */ }

    // Phase 4: wait until no live process is entering or holds a smaller (ticket, idSuffix).
    while (true) {
      const entries = readdirSync(claimsDir);
      if (!entries.includes(ticketName)) {
        throw new Error(`DSH remote state lock ticket disappeared (${lockPath})`);
      }
      let blocked = false;
      for (const name of entries) {
        if (name === ticketName) continue;
        const em = ENTERING_RE.exec(name);
        if (em) {
          const otherPid = Number(em[1]);
          if (!isPidAlive(otherPid)) {
            try { unlinkSync(join(claimsDir, name)); } catch { /* ignore */ }
          } else {
            blocked = true;
          }
          continue;
        }
        const tm = TICKET_RE.exec(name);
        if (tm) {
          const otherTicket = BigInt(`0x${tm[1]}`);
          const otherPid = Number(tm[2]);
          const otherSuffix = `${tm[2]}-${tm[3]}`;
          if (!isPidAlive(otherPid)) {
            try { unlinkSync(join(claimsDir, name)); } catch { /* ignore */ }
          } else if (otherTicket < myTicket || (otherTicket === myTicket && otherSuffix < idSuffix)) {
            blocked = true;
          }
        }
      }
      if (!blocked) break;
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for DSH remote state lock (${lockPath})`);
      }
      await new Promise((r) => setTimeout(r, 8));
    }

    // Record holder metadata in persistent lock file (file itself is never deleted).
    try {
      writeFileSync(lockPath, JSON.stringify({ pid: process.pid, token: idSuffix, ticket: hex16, ts: Date.now() }) + '\n', { mode: 0o600 });
    } catch { /* non-fatal */ }

    return await fn();
  } finally {
    try { unlinkSync(enteringPath); } catch { /* ignore */ }
    if (ticketPath) {
      try { unlinkSync(ticketPath); } catch { /* ignore */ }
    }
    releaseInProcess();
    if (inProcessLocks.get(lockPath) === nextTail) {
      inProcessLocks.delete(lockPath);
    }
  }
}

export function writeRuntimeInfo(info, filePath = defaultRuntimePath(), { overwriteLiveOther = false } = {}) {
  if (!overwriteLiveOther) {
    const existing = readRuntimeInfo(filePath);
    if (existing && existing.pid !== process.pid) {
      return false;
    }
  }
  saveRemoteState({
    pid: process.pid,
    startedAt: new Date().toISOString(),
    ...info,
  }, filePath);
  return true;
}

export function readRuntimeInfo(filePath = defaultRuntimePath()) {
  try {
    const info = loadRemoteState(filePath);
    if (!info || !isPidAlive(info.pid)) return null;
    return info;
  } catch {
    return null;
  }
}

export function removeRuntimeInfo(filePath = defaultRuntimePath()) {
  try {
    const info = loadRemoteState(filePath);
    if (info && info.pid === process.pid) {
      unlinkSync(filePath);
    }
  } catch {
    // ignore
  }
}

/**
 * Atomically claim exclusive HostBridge ownership for a state directory across OS processes.
 * Prevents two DSH processes sharing the same state.json from fighting over the same Relay host_id.
 */
export async function claimBridgeOwnership(
  ownerInfo = {},
  statePath = defaultStatePath(),
  { pid = process.pid, isAlive = isPidAlive } = {},
) {
  const targetStatePath = resolveStatePath(statePath);
  const lockPath = defaultBridgeLockPath(targetStatePath);
  return await withStateLock(() => {
    let existing = null;
    try {
      existing = loadRemoteState(lockPath);
    } catch {
      existing = null;
    }
    const sameOwner = existing
      && existing.pid === pid
      && (!existing.instanceId || !ownerInfo.instanceId || existing.instanceId === ownerInfo.instanceId);
    if (existing && Number.isInteger(existing.pid) && !sameOwner && isAlive(existing.pid)) {
      return { acquired: false, owner: existing };
    }
    const record = {
      pid,
      instanceId: ownerInfo.instanceId || '',
      hostId: ownerInfo.hostId || '',
      origin: ownerInfo.origin || '',
      advertisedOrigin: ownerInfo.advertisedOrigin || '',
      acquiredAt: new Date().toISOString(),
    };
    saveRemoteState(record, lockPath);
    return { acquired: true, owner: record };
  }, targetStatePath);
}

export function readBridgeOwnership(
  statePath = defaultStatePath(),
  { isAlive = isPidAlive } = {},
) {
  try {
    const lockPath = defaultBridgeLockPath(resolveStatePath(statePath));
    const existing = loadRemoteState(lockPath);
    if (!existing || !Number.isInteger(existing.pid) || !isAlive(existing.pid)) {
      return null;
    }
    return existing;
  } catch {
    return null;
  }
}

function extractPortFromOrigin(origin) {
  if (!origin || typeof origin !== 'string') return null;
  try {
    const parsed = new URL(origin);
    if (parsed.port) {
      const p = Number(parsed.port);
      return Number.isInteger(p) && p > 0 ? p : null;
    }
    return parsed.protocol === 'https:' ? 443 : parsed.protocol === 'http:' ? 80 : null;
  } catch {
    return null;
  }
}

export function detectLocalRunningHost({
  statePath = defaultStatePath(),
  runtimePath,
  currentPid = process.pid,
  isAlive = isPidAlive,
  readRuntime,
  readBridgeOwner,
} = {}) {
  const targetStatePath = resolveStatePath(statePath);
  const effectiveRuntimePath = runtimePath || defaultRuntimePathForState(targetStatePath);
  const bridgeOwner = typeof readBridgeOwner === 'function'
    ? readBridgeOwner()
    : readBridgeOwnership(targetStatePath, { isAlive });
  const runtime = typeof readRuntime === 'function'
    ? readRuntime()
    : readRuntimeInfo(effectiveRuntimePath);
  let existingState = null;
  try {
    existingState = loadRemoteState(targetStatePath);
  } catch {
    existingState = null;
  }

  if (bridgeOwner && Number.isInteger(bridgeOwner.pid) && bridgeOwner.pid !== currentPid && isAlive(bridgeOwner.pid)) {
    const origin = bridgeOwner.advertisedOrigin
      || bridgeOwner.origin
      || (runtime?.pid === bridgeOwner.pid ? (runtime.advertisedOrigin || runtime.origin || '') : '');
    return {
      running: true,
      source: 'bridge-owner.json',
      pid: bridgeOwner.pid,
      hostId: bridgeOwner.hostId || existingState?.host?.hostId || '',
      origin,
      port: extractPortFromOrigin(origin),
      bridgeOwner,
      runtime: runtime || null,
    };
  }

  if (runtime && Number.isInteger(runtime.pid) && runtime.pid !== currentPid && isAlive(runtime.pid)) {
    const hasConfiguredBridge = Boolean(
      existingState?.function?.url && existingState?.host?.hostId && existingState?.enabled !== false,
    );
    const origin = runtime.advertisedOrigin || runtime.origin || '';
    if (hasConfiguredBridge) {
      return {
        running: true,
        source: 'runtime.json',
        pid: runtime.pid,
        hostId: existingState.host.hostId,
        origin,
        port: extractPortFromOrigin(origin),
        bridgeOwner: null,
        runtime,
      };
    }
    return {
      running: false,
      unboundRuntime: runtime,
      bridgeOwner: null,
      runtime,
    };
  }

  return {
    running: false,
    bridgeOwner: null,
    runtime: runtime || null,
  };
}

export function formatLocalHostConflictError(info) {
  const pid = info?.pid ?? 'unknown';
  const portText = info?.port ? `，端口 ${info.port}` : '';
  const originText = info?.origin ? `，地址 ${info.origin}` : '';
  const hostText = info?.hostId ? `，hostId ${info.hostId}` : '';
  const enPort = info?.port ? `, port ${info.port}` : '';
  const enOrigin = info?.origin ? `, ${info.origin}` : '';
  const err = new Error(
    `检测到本机已有另一个正在运行的 dsh-remote 宿主进程（PID ${pid}${portText}${originText}${hostText}）。请先停止旧进程（例如执行 kill ${pid}）后再重新初始化或绑定。\n` +
    `Another local dsh-remote host process is already running (PID ${pid}${enPort}${enOrigin}). Stop it first (e.g. kill ${pid}) before initializing or binding.`,
  );
  err.code = 'LOCAL_HOST_ALREADY_RUNNING';
  err.status = 409;
  err.details = {
    code: 'LOCAL_HOST_ALREADY_RUNNING',
    pid: info?.pid ?? null,
    hostId: info?.hostId || '',
    origin: info?.origin || '',
    port: info?.port ?? null,
    source: info?.source || '',
  };
  return err;
}

export async function releaseBridgeOwnership(
  instanceId = '',
  statePath = defaultStatePath(),
  { pid = process.pid } = {},
) {
  const targetStatePath = resolveStatePath(statePath);
  const lockPath = defaultBridgeLockPath(targetStatePath);
  try {
    return await withStateLock(() => {
      let existing = null;
      try {
        existing = loadRemoteState(lockPath);
      } catch {
        existing = null;
      }
      if (!existing) return false;
      if (existing.pid !== pid) return false;
      if (instanceId && existing.instanceId && existing.instanceId !== instanceId) return false;
      try { unlinkSync(lockPath); return true; } catch { return false; }
    }, targetStatePath);
  } catch {
    return false;
  }
}

export function sanitizeHostId(raw) {
  const cleaned = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return cleaned || `host-${randomBytes(3).toString('hex')}`;
}

export function defaultHostIdentity() {
  const host = hostname();
  return {
    hostId: sanitizeHostId(host),
    hostName: host || 'dsh-host',
  };
}

export function generateE2eeSecret() {
  return randomBytes(32).toString('base64url');
}

export function e2eeFingerprint(secret) {
  const bytes = decodeMasterSecret(secret);
  const digest = createHash('sha256').update(bytes).digest();
  const parts = [];
  for (let i = 0; i < 6; i += 2) {
    parts.push(digest.subarray(i, i + 2).toString('hex'));
  }
  return parts.join(':');
}

export function ensureE2eeConfig(state, { rotate = false } = {}) {
  const existing = state?.e2ee?.secret;
  if (!rotate && existing) {
    try {
      const normalized = normalizePairingKey(existing);
      const fingerprint = e2eeFingerprint(normalized);
      const needsMetaUpdate = !state.e2ee.algorithm || state.e2ee.fingerprint !== fingerprint || normalized !== existing;
      return {
        changed: needsMetaUpdate,
        e2ee: {
          algorithm: state.e2ee.algorithm || E2EE_ALGORITHM,
          secret: normalized,
          fingerprint,
          createdAt: state.e2ee.createdAt || state.updatedAt || new Date().toISOString(),
        },
      };
    } catch {
      // Regenerate if existing key is malformed.
    }
  }
  const secret = generateE2eeSecret();
  return {
    changed: true,
    e2ee: {
      algorithm: E2EE_ALGORITHM,
      secret,
      fingerprint: e2eeFingerprint(secret),
      createdAt: new Date().toISOString(),
    },
  };
}
