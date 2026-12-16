import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { gzipSync, gunzipSync } from 'node:zlib';
import type { Db } from '../db/types.js';
import { getDefaultDbPath } from '../db/index.js';

const API = 'https://api.github.com';
const MAGIC = Buffer.from('FAPIGHA1\\0');
const DEFAULT_INTERVAL_MS = 60 * 60 * 1000;
const DEFAULT_RETENTION = 30;
const TIMEOUT_MS = 45_000;

type GitHubFile = { name: string; path: string; sha: string; type: string };

function config() {
  const repo = (process.env.FREEAPI_GITHUB_BACKUP_REPO ?? '').trim();
  if (!repo) return null;
  if (!/^[A-Za-z0-9_.-]+\\/[A-Za-z0-9_.-]+$/.test(repo)) {
    throw new Error('FREEAPI_GITHUB_BACKUP_REPO must be owner/repository');
  }
  const token = (process.env.FREEAPI_GITHUB_BACKUP_TOKEN ?? '').trim();
  if (!token) throw new Error('FREEAPI_GITHUB_BACKUP_TOKEN is required when GitHub database backup is enabled');
  const keyHex = (process.env.FREEAPI_GITHUB_BACKUP_KEY ?? process.env.ENCRYPTION_KEY ?? '').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error('FREEAPI_GITHUB_BACKUP_KEY or ENCRYPTION_KEY must be a 64-character hex key');
  }
  const branch = (process.env.FREEAPI_GITHUB_BACKUP_BRANCH ?? 'main').trim() || 'main';
  const retentionRaw = Number(process.env.FREEAPI_GITHUB_BACKUP_RETENTION ?? DEFAULT_RETENTION);
  const retention = Number.isInteger(retentionRaw) && retentionRaw >= 2 ? Math.min(retentionRaw, 500) : DEFAULT_RETENTION;
  const intervalRaw = Number(process.env.FREEAPI_GITHUB_BACKUP_INTERVAL_MS ?? DEFAULT_INTERVAL_MS);
  const interval = Number.isFinite(intervalRaw) && intervalRaw >= 60_000 ? Math.floor(intervalRaw) : DEFAULT_INTERVAL_MS;
  return { repo, token, key: Buffer.from(keyHex, 'hex'), branch, retention, interval };
}

async function github(pathname: string, init: RequestInit = {}): Promise<Response> {
  const cfg = config();
  if (!cfg) throw new Error('GitHub backup is not configured');
  const headers = new Headers(init.headers);
  if (!headers.has('Accept')) headers.set('Accept', 'application/vnd.github+json');
  headers.set('Authorization', `Bearer ${cfg.token}`);
  headers.set('X-GitHub-Api-Version', '2022-11-28');
  headers.set('User-Agent', 'FreeLLMAPI-Encrypted-Backup');
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  return fetch(`${API}${pathname}`, {
    ...init,
    headers,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
}

function encrypt(data: Buffer, key: Buffer): Buffer {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), encrypted]);
}

function decrypt(data: Buffer, key: Buffer): Buffer {
  if (data.length < MAGIC.length + 28 || !data.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new Error('GitHub backup has an unknown or damaged format');
  }
  const ivStart = MAGIC.length;
  const tagStart = ivStart + 12;
  const bodyStart = tagStart + 16;
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, data.subarray(ivStart, tagStart));
  decipher.setAuthTag(data.subarray(tagStart, bodyStart));
  return Buffer.concat([decipher.update(data.subarray(bodyStart)), decipher.final()]);
}

function apiRepoPath(repo: string, suffix = ''): string {
  return `/repos/${repo}/contents${suffix}`;
}

async function listSnapshots(): Promise<GitHubFile[]> {
  const cfg = config();
  if (!cfg) return [];
  const response = await github(`${apiRepoPath(cfg.repo, '/backups')}?ref=${encodeURIComponent(cfg.branch)}`);
  if (response.status === 404) return [];
  if (!response.ok) throw new Error(`GitHub backup listing failed: HTTP ${response.status}`);
  const data: unknown = await response.json();
  if (!Array.isArray(data)) return [];
  return data.filter((item: any) =>
    item && item.type === 'file' && typeof item.path === 'string' &&
    /^backups\\/freeapi-.*\\.fapi$/.test(item.path) &&
    typeof item.sha === 'string'
  ) as GitHubFile[];
}

async function downloadSnapshot(file: GitHubFile): Promise<Buffer> {
  const cfg = config();
  if (!cfg) throw new Error('GitHub backup is not configured');
  const response = await github(`${apiRepoPath(cfg.repo, `/${file.path.split('/').map(encodeURIComponent).join('/')}`)}?ref=${encodeURIComponent(cfg.branch)}`, {
    headers: { Accept: 'application/vnd.github.raw' },
  });
  if (!response.ok) throw new Error(`GitHub backup download failed: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

async function uploadSnapshot(filename: string, payload: Buffer): Promise<void> {
  const cfg = config();
  if (!cfg) throw new Error('GitHub backup is not configured');
  const filePath = `backups/${filename}`;
  const response = await github(apiRepoPath(cfg.repo, `/${filePath.split('/').map(encodeURIComponent).join('/')}`), {
    method: 'PUT',
    body: JSON.stringify({
      message: `backup: ${filename}`,
      content: payload.toString('base64'),
      branch: cfg.branch,
    }),
  });
  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(`GitHub backup upload failed: HTTP ${response.status}${detail ? ` — ${detail.slice(0, 180)}` : ''}`);
  }
}

async function pruneSnapshots(files: GitHubFile[]): Promise<void> {
  const cfg = config();
  if (!cfg || files.length <= cfg.retention) return;
  const stale = [...files].sort((a, b) => b.name.localeCompare(a.name)).slice(cfg.retention);
  for (const file of stale) {
    const response = await github(apiRepoPath(cfg.repo, `/${file.path.split('/').map(encodeURIComponent).join('/')}`), {
      method: 'DELETE',
      body: JSON.stringify({
        message: `backup: rotate old snapshot ${file.name}`,
        sha: file.sha,
        branch: cfg.branch,
      }),
    });
    if (!response.ok && response.status !== 404) {
      console.warn(`[github-backup] could not rotate ${file.name}: HTTP ${response.status}`);
    }
  }
}

export async function restoreGitHubDbBackupIfNeeded(dbPath = getDefaultDbPath()): Promise<void> {
  const cfg = config();
  if (!cfg) return;
  if (dbPath === ':memory:') return;
  if (fs.existsSync(dbPath) && fs.statSync(dbPath).size > 0) {
    console.log('[github-backup] local database exists; restore skipped');
    return;
  }

  const files = await listSnapshots();
  if (files.length === 0) {
    console.warn('[github-backup] no remote snapshot exists yet; first boot will start with a new database');
    return;
  }

  const latest = [...files].sort((a, b) => b.name.localeCompare(a.name))[0];
  const encrypted = await downloadSnapshot(latest);
  const plain = gunzipSync(decrypt(encrypted, cfg.key));
  if (plain.length < 16 || plain.subarray(0, 16).toString('binary') !== 'SQLite format 3\\0') {
    throw new Error('GitHub backup did not contain a valid SQLite database');
  }

  fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const tempPath = `${dbPath}.github-restoring`;
  fs.writeFileSync(tempPath, plain, { mode: 0o600 });
  fs.renameSync(tempPath, dbPath);
  console.log(`[github-backup] restored ${plain.length} bytes from ${latest.name}`);
}

export async function backupGitHubDbNow(db: Db, dbPath = getDefaultDbPath()): Promise<void> {
  const cfg = config();
  if (!cfg || dbPath === ':memory:') return;
  if (!fs.existsSync(dbPath)) throw new Error(`SQLite database file is missing: ${dbPath}`);

  try {
    db.pragma('wal_checkpoint(TRUNCATE)');
  } catch (error) {
    console.warn('[github-backup] WAL checkpoint was not available; continuing with a best-effort snapshot');
  }

  const plain = fs.readFileSync(dbPath);
  if (plain.length < 16 || plain.subarray(0, 16).toString('binary') !== 'SQLite format 3\\0') {
    throw new Error('Refusing to upload: local file is not a valid SQLite database');
  }

  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\\.\\d{3}Z$/, 'Z');
  const filename = `freeapi-${stamp}-${crypto.randomBytes(3).toString('hex')}.fapi`;
  const payload = encrypt(gzipSync(plain), cfg.key);
  await uploadSnapshot(filename, payload);

  // Verify the uploaded bytes can be read back before old snapshots are rotated.
  const files = await listSnapshots();
  const uploaded = files.find(file => file.name === filename);
  if (!uploaded) throw new Error('GitHub upload returned success but the new snapshot was not listed');
  const check = await downloadSnapshot(uploaded);
  if (!crypto.timingSafeEqual(crypto.createHash('sha256').update(check).digest(), crypto.createHash('sha256').update(payload).digest())) {
    throw new Error('GitHub backup verification failed: uploaded bytes do not match');
  }
  // Also authenticate the GCM tag after the round-trip.
  decrypt(check, cfg.key);
  await pruneSnapshots(files);
  console.log(`[github-backup] verified ${plain.length} bytes in ${filename}; retained up to ${cfg.retention} snapshots`);
}

export function startGitHubDbBackupPump(db: Db, dbPath = getDefaultDbPath()): (() => void) | null {
  const cfg = config();
  if (!cfg) return null;
  let running = false;
  const run = async () => {
    if (running) return;
    running = true;
    try {
      await backupGitHubDbNow(db, dbPath);
    } catch (error) {
      console.error(`[github-backup] ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      running = false;
    }
  };
  void run();
  const timer = setInterval(() => { void run(); }, cfg.interval);
  timer.unref?.();
  return () => clearInterval(timer);
}
