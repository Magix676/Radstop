import util from 'node:util';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import pkg from 'pg';
import * as tf from '@tensorflow/tfjs-node';
import * as nsfwjs from 'nsfwjs';

if (typeof util.isNullOrUndefined !== 'function') {
  util.isNullOrUndefined = (value) => value === null || value === undefined;
}

if (typeof util.isArray !== 'function') {
  util.isArray = Array.isArray;
}

const { Pool } = pkg;

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3001);

const authConnectionString = process.env.AUTH_DATABASE_URL || process.env.DATABASE_URL;
if (!authConnectionString) {
  throw new Error('AUTH_DATABASE_URL is required. Set it in your environment or .env file.');
}

const authPool = new Pool({ connectionString: authConnectionString });
const dataPool = process.env.DATA_DATABASE_URL
  ? new Pool({ connectionString: process.env.DATA_DATABASE_URL })
  : authPool;

const sessions = new Map();
const suppressedAuthorizations = new Map();
const SESSION_COOKIE = 'radcom_session';
const LOGOUT_COOKIE = 'radcom_logged_out';
const SUPPRESSED_AUTH_TTL_MS = 1000 * 60 * 5;
const cookieSecurityOptions = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production'
};

const AUTH_TABLE = process.env.AUTH_TABLE || 'users';
const AUTH_USERNAME_COLUMN = process.env.AUTH_USERNAME_COLUMN || 'username';
const AUTH_PASSWORD_COLUMN = process.env.AUTH_PASSWORD_COLUMN || 'password';
const AUTH_PASSWORD_HASH_COLUMN = process.env.AUTH_PASSWORD_HASH_COLUMN || 'password_hash';
const AUTH_PASSWORD_MODE = process.env.AUTH_PASSWORD_MODE || 'auto';
const AUTH_QUERY = process.env.AUTH_QUERY || `SELECT * FROM ${AUTH_TABLE} WHERE ${AUTH_USERNAME_COLUMN} = $1 LIMIT 1`;

const DATA_TABLE = process.env.DATA_TABLE || 'image_records';
const DATA_SORT_COLUMN = process.env.DATA_SORT_COLUMN || 'captured_at';
const DATA_LIMIT = Number(process.env.DATA_LIMIT || 25);
const DATA_QUERY = process.env.DATA_QUERY || `SELECT * FROM ${DATA_TABLE} ORDER BY ${DATA_SORT_COLUMN} DESC LIMIT ${DATA_LIMIT}`;

const EXTERNAL_API_BASE_URL = (process.env.EXTERNAL_API_BASE_URL || 'https://api.epicquest.live').replace(/\/+$/, '');
const EXTERNAL_API_PATH = process.env.EXTERNAL_API_PATH || '/';
const IMAGE_BASE_URL = (process.env.IMAGE_BASE_URL || 'https://img.radie.app').replace(/\/+$/, '');
const RADIE_BASE_URL = (process.env.RADIE_BASE_URL || 'https://radie.app').replace(/\/+$/, '');
const LAUNCHER_BASE_URL = (process.env.LAUNCHER_BASE_URL || 'https://launcher.radie.app').replace(/\/+$/, '');
const ACCOUNT_BASE_URL = (process.env.ACCOUNT_BASE_URL || 'https://accounts.epicquest.live/account').replace(/\/+$/, '');
const ENABLE_NSFWJS = process.env.ENABLE_NSFWJS !== 'false';
const NSFW_THRESHOLD = Number(process.env.NSFW_THRESHOLD || 0.4);
const DATA_SYNC_INTERVAL_MS = Number(process.env.DATA_SYNC_INTERVAL_MS || 60000);
const DATA_SYNC_ENABLED = process.env.DATA_SYNC_ENABLED !== 'false';
const DATA_SYNC_ON_START = process.env.DATA_SYNC_ON_START !== 'false';
const SEARCH_QUERY_LIMIT = Number(process.env.SEARCH_QUERY_LIMIT || 200);

const nsfwModelPromise = ENABLE_NSFWJS
  ? nsfwjs.load().catch((error) => {
      console.warn('Unable to load nsfwjs model:', error.message);
      return null;
    })
  : Promise.resolve(null);

const cspPolicy = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "script-src 'self' https://code.jquery.com https://cdn.jsdelivr.net",
  "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'",
  "img-src 'self' https://img.radie.app data:",
  "connect-src 'self'",
  "font-src 'self' https://cdn.jsdelivr.net data:",
  "frame-src 'self'",
  "form-action 'self'",
  "upgrade-insecure-requests"
].join('; ');

app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', cspPolicy);
  next();
});

let authRealm = process.env.AUTH_REALM || 'Radstop';

function setAuthRealm(value) {
  authRealm = value;
}

function getAuthRealm() {
  return authRealm;
}

function sendUnauthorized(res) {
  return res.status(401).type('text/plain').send('401 Unauthorized\n');
}

function challengeAuth(res) {
  res.setHeader('WWW-Authenticate', `Basic realm="${getAuthRealm()}"`);
  return sendUnauthorized(res);
}

function sendLogoutSuccessful(res) {
  return res.status(200).type('text/plain').send('Logout successful\n');
}

function getAuthorizationFingerprint(authorizationHeader) {
  if (typeof authorizationHeader !== 'string' || !authorizationHeader.startsWith('Basic ')) {
    return null;
  }

  return crypto.createHash('sha256').update(authorizationHeader).digest('hex');
}

function suppressAuthorizationHeader(authorizationHeader) {
  const fingerprint = getAuthorizationFingerprint(authorizationHeader);
  if (!fingerprint) {
    return;
  }

  suppressedAuthorizations.set(fingerprint, Date.now() + SUPPRESSED_AUTH_TTL_MS);
}

function isSuppressedAuthorization(authorizationHeader) {
  const fingerprint = getAuthorizationFingerprint(authorizationHeader);
  if (!fingerprint) {
    return false;
  }

  const expiresAt = suppressedAuthorizations.get(fingerprint);
  if (!expiresAt) {
    return false;
  }

  suppressedAuthorizations.delete(fingerprint);
  return expiresAt > Date.now();
}

function parseBasicAuthHeader(header) {
  if (typeof header !== 'string' || !header.startsWith('Basic ')) {
    return null;
  }

  const encoded = header.slice(6).trim();
  if (!encoded) {
    return null;
  }

  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const separatorIndex = decoded.indexOf(':');
  if (separatorIndex === -1) {
    return null;
  }

  return {
    username: decoded.slice(0, separatorIndex),
    password: decoded.slice(separatorIndex + 1)
  };
}

function createSession(user) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, {
    user,
    createdAt: new Date().toISOString()
  });
  return token;
}

function requireSession(req, res, next) {
  const token = req.cookies?.[SESSION_COOKIE];
  if (!token || !sessions.has(token)) {
    return sendUnauthorized(res);
  }
  req.session = sessions.get(token);
  next();
}

async function authenticateRequestAuthorization(authorizationHeader) {
  const parsed = parseBasicAuthHeader(authorizationHeader);
  if (!parsed) {
    return null;
  }

  return authenticate(parsed.username, parsed.password);
}

async function authorizeRequest(req, res, next) {
  const sessionToken = req.cookies?.[SESSION_COOKIE];
  if (sessionToken && sessions.has(sessionToken)) {
    req.session = sessions.get(sessionToken);
    return next();
  }

  if (isSuppressedAuthorization(req.headers.authorization)) {
    return challengeAuth(res);
  }

  const user = await authenticateRequestAuthorization(req.headers.authorization);
  if (!user) {
    return challengeAuth(res);
  }

  const token = createSession(user);
  res.cookie(SESSION_COOKIE, token, {
    ...cookieSecurityOptions,
    maxAge: 1000 * 60 * 60 * 8
  });
  req.session = sessions.get(token);
  return next();
}

async function verifyPassword(row, password) {
  const storedPlain = row[AUTH_PASSWORD_COLUMN];
  const storedHash = row[AUTH_PASSWORD_HASH_COLUMN];

  if (AUTH_PASSWORD_MODE === 'plaintext' || (AUTH_PASSWORD_MODE === 'auto' && typeof storedPlain === 'string')) {
    return storedPlain === password;
  }

  if (AUTH_PASSWORD_MODE === 'bcrypt' || (AUTH_PASSWORD_MODE === 'auto' && typeof storedHash === 'string')) {
    return bcrypt.compare(password, storedHash);
  }

  return false;
}

async function authenticate(username, password) {
  const result = await authPool.query(AUTH_QUERY, [username]);
  if (!result.rows.length) {
    return null;
  }

  const user = result.rows[0];
  const isValid = await verifyPassword(user, password);
  if (!isValid) {
    return null;
  }

  return {
    id: user.id ?? user.user_id ?? user.uuid ?? null,
    username: user[AUTH_USERNAME_COLUMN],
    role: user.role ?? user.user_role ?? null,
    email: user.email ?? null
  };
}

function pickString(value) {
  if (typeof value === 'string' && value.trim()) {
    return value.trim();
  }
  return null;
}

function getNestedString(source, keys) {
  for (const key of keys) {
    const parts = key.split('.');
    let current = source;
    let found = true;

    for (const part of parts) {
      if (!current || typeof current !== 'object' || !(part in current)) {
        found = false;
        break;
      }
      current = current[part];
    }

    const candidate = pickString(current);
    if (candidate) {
      return candidate;
    }
  }

  return null;
}

function buildImageUrl(value) {
  if (!value) {
    return null;
  }

  if (typeof value !== 'string') {
    value = String(value);
  }

  if (/^https?:\/\//i.test(value) || /^data:/i.test(value)) {
    return value;
  }

  if (value.startsWith('//')) {
    return `https:${value}`;
  }

  if (value.startsWith('/')) {
    return `${IMAGE_BASE_URL}${value}`;
  }

  if (value.includes('img.radie.app')) {
    return value;
  }

  return `${IMAGE_BASE_URL}/${value.replace(/^\/+/, '')}`;
}

function getAccountName(row) {
  return getNestedString(row, [
    'account_username',
    'username',
    'user',
    'owner',
    'handle',
    'screen_name',
    'author'
  ]) || 'Unknown account';
}

function getLabel(row) {
  return getNestedString(row, [
    'image_name',
    'filename',
    'file_name',
    'name',
    'asset_name',
    'slug',
    'key'
  ]) || 'Unnamed image';
}

function getImageNameFromUrl(url) {
  if (!url) {
    return null;
  }

  const raw = url.split('?')[0].split('#')[0];
  const last = raw.split('/').filter(Boolean).pop();
  return last || null;
}

function getTimestamp(row) {
  return row.captured_at || row.created_at || row.timestamp || row.date || row.updated_at || null;
}

function normalizeRecord(row, fallbackSource = 'database') {
  const data = { ...row };
  const imageUrl = buildImageUrl(
    data.image_url ||
      data.url ||
      data.path ||
      data.source_url ||
      data.thumbnail ||
      data.preview ||
      data.image ||
      data.media_url
  );

  data.image_name = getLabel(row) || getImageNameFromUrl(imageUrl) || 'Unnamed image';
  data.account_username = getAccountName(row);
  data.image_url = imageUrl;
  data.source = pickString(data.source) || pickString(data.platform) || pickString(data.channel) || fallbackSource;
  data.mime_type = pickString(data.mime_type) || pickString(data.content_type) || null;
  data.width = data.width ?? data.image_width ?? null;
  data.height = data.height ?? data.image_height ?? null;
  data.captured_at = getTimestamp(row);
  data.account_profile_url = getAccountProfileUrl(data.account_username);

  if (!data.nsfw_score && data.nsfw !== undefined) {
    data.nsfw_score = data.nsfw;
  }

  if (!data.nsfw_score && data.score !== undefined) {
    data.nsfw_score = data.score;
  }

  return data;
}

function getAccountProfileUrl(accountUsername) {
  if (!accountUsername || typeof accountUsername !== 'string') {
    return null;
  }

  const normalized = accountUsername.trim();
  if (!normalized || normalized.startsWith('player-')) {
    return null;
  }

  return `${ACCOUNT_BASE_URL}/${encodeURIComponent(normalized)}`;
}

function isCandidateRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }

  return Boolean(
    getNestedString(value, [
      'image_name',
      'filename',
      'file_name',
      'image_url',
      'url',
      'path',
      'source_url',
      'thumbnail',
      'preview',
      'image',
      'media_url',
      'username',
      'account_username',
      'user',
      'owner',
      'handle',
      'screen_name',
      'author'
    ])
  );
}

function dedupeRecords(records) {
  const seen = new Set();
  return records.filter((record) => {
    const key = [record.image_url, record.account_username, record.image_name].join('|');
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

async function ensureDataSchema() {
  if (!dataPool) {
    return;
  }

  await dataPool.query(`
    CREATE TABLE IF NOT EXISTS image_records (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      image_name TEXT,
      account_username TEXT,
      image_url TEXT UNIQUE,
      source TEXT,
      mime_type TEXT,
      width INTEGER,
      height INTEGER,
      captured_at TIMESTAMPTZ,
      nsfw_score DOUBLE PRECISION,
      nsfw_flag BOOLEAN,
      nsfw_classifications JSONB,
      metadata JSONB,
      created_at TIMESTAMPTZ DEFAULT now(),
      updated_at TIMESTAMPTZ DEFAULT now()
    )
  `);

  await dataPool.query(`
    CREATE INDEX IF NOT EXISTS image_records_captured_at_idx
    ON image_records (captured_at DESC)
  `);

  await dataPool.query(`
    CREATE INDEX IF NOT EXISTS image_records_account_username_idx
    ON image_records (lower(account_username))
  `);

  await dataPool.query(`
    CREATE INDEX IF NOT EXISTS image_records_image_name_idx
    ON image_records (lower(image_name))
  `);
}

function buildRecordMetadata(record) {
  const metadata = {};
  const reservedKeys = new Set([
    'id',
    'image_name',
    'account_username',
    'account_profile_url',
    'image_url',
    'source',
    'mime_type',
    'width',
    'height',
    'captured_at',
    'nsfw_score',
    'nsfw_flag',
    'nsfw_classifications'
  ]);

  for (const [key, value] of Object.entries(record)) {
    if (reservedKeys.has(key) || value === undefined || value === null) {
      continue;
    }

    metadata[key] = value;
  }

  return metadata;
}

async function persistRecords(records) {
  if (!dataPool || !records.length) {
    return [];
  }

  await ensureDataSchema();

  const sql = `
    INSERT INTO image_records (
      image_name,
      account_username,
      image_url,
      source,
      mime_type,
      width,
      height,
      captured_at,
      nsfw_score,
      nsfw_flag,
      nsfw_classifications,
      metadata
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, CAST($11 AS jsonb), CAST($12 AS jsonb))
    ON CONFLICT (image_url) DO UPDATE SET
      image_name = EXCLUDED.image_name,
      account_username = EXCLUDED.account_username,
      source = EXCLUDED.source,
      mime_type = EXCLUDED.mime_type,
      width = EXCLUDED.width,
      height = EXCLUDED.height,
      captured_at = EXCLUDED.captured_at,
      nsfw_score = EXCLUDED.nsfw_score,
      nsfw_flag = EXCLUDED.nsfw_flag,
      nsfw_classifications = EXCLUDED.nsfw_classifications,
      metadata = EXCLUDED.metadata,
      updated_at = now()
  `;

  for (const record of records) {
    const capturedAt = record.captured_at ? new Date(record.captured_at).toISOString() : new Date().toISOString();
    await dataPool.query(sql, [
      record.image_name || null,
      record.account_username || null,
      record.image_url || null,
      record.source || null,
      record.mime_type || null,
      Number.isFinite(Number(record.width)) ? Number(record.width) : null,
      Number.isFinite(Number(record.height)) ? Number(record.height) : null,
      capturedAt,
      Number.isFinite(Number(record.nsfw_score)) ? Number(record.nsfw_score) : null,
      Boolean(record.nsfw_flag),
      JSON.stringify(record.nsfw_classifications ?? null),
      JSON.stringify(buildRecordMetadata(record))
    ]);
  }

  return records;
}

async function fetchLauncherRecords() {
  const response = await fetch(`${LAUNCHER_BASE_URL}/api/photos/v1/feed?skip=0&take=${DATA_LIMIT}`, {
    headers: {
      Accept: 'application/json'
    }
  });

  if (!response.ok) {
    throw new Error(`launcher.radie.app responded with ${response.status}`);
  }

  const payload = await response.json();
  const radieRecords = extractRadieApiRecords(payload);
  if (!radieRecords.length) {
    return [];
  }

  return enrichRecords(radieRecords);
}

async function syncLatestRecords() {
  if (!DATA_SYNC_ENABLED) {
    return [];
  }

  const records = await fetchLauncherRecords();
  if (!records.length) {
    return [];
  }

  return persistRecords(records);
}

async function queryStoredItems(searchTerm = '') {
  if (!dataPool) {
    return [];
  }

  try {
    await ensureDataSchema();
  } catch (error) {
    console.warn('Failed to prepare image_records table:', error.message);
    return [];
  }

  const normalizedSearch = searchTerm.trim().toLowerCase();
  const hasSearch = normalizedSearch.length > 0;
  const sql = hasSearch
    ? `
        SELECT * FROM image_records
        WHERE (
          lower(COALESCE(image_name, '')) LIKE $1 OR
          lower(COALESCE(account_username, '')) LIKE $1 OR
          lower(COALESCE(source, '')) LIKE $1 OR
          lower(COALESCE(image_url, '')) LIKE $1
        )
        ORDER BY captured_at DESC
        LIMIT $2
      `
    : `
        SELECT * FROM image_records
        ORDER BY captured_at DESC
        LIMIT $1
      `;

  const params = hasSearch
    ? [`%${normalizedSearch}%`, SEARCH_QUERY_LIMIT]
    : [SEARCH_QUERY_LIMIT];

  try {
    const result = await dataPool.query(sql, params);
    return result.rows.map((row) => normalizeRecord(row, 'database'));
  } catch (error) {
    console.warn('Failed to query stored image_records:', error.message);
    return [];
  }
}

function sanitizeText(value) {
  if (typeof value !== 'string') {
    return '';
  }

  return value
    .replace(/<!-- -->/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractRadieRecords(html) {
  if (!html || typeof html !== 'string') {
    return [];
  }

  const matches = [...html.matchAll(/<img\b[^>]*src="([^"]*img\.radie\.app[^"]*)"[^>]*>/gi)];
  const records = [];
  const seen = new Set();

  for (const match of matches) {
    const imageUrl = match[1];
    const tag = match[0];
    const altText = sanitizeText(tag.match(/alt="([^"]*)"/i)?.[1] || '');
    const blockStart = Math.max(0, match.index - 1200);
    const blockEnd = Math.min(html.length, match.index + 2200);
    const block = html.slice(blockStart, blockEnd);

    const roomMatch = block.match(/href="\/room\/([^"]+)"/i);
    const userMatch = block.match(/href="\/user\/([^"]+)"/i);

    const roomName = roomMatch ? decodeURIComponent(roomMatch[1]) : altText;
    const username = userMatch ? decodeURIComponent(userMatch[1]) : 'Unknown account';
    const record = normalizeRecord({
      image_name: roomName || altText || getImageNameFromUrl(imageUrl) || 'Unnamed image',
      account_username: username,
      image_url: imageUrl,
      source: 'radie.app',
      captured_at: new Date().toISOString()
    }, 'radie.app');

    const key = [record.image_url, record.account_username, record.image_name].join('|');
    if (seen.has(key)) {
      continue;
    }

    seen.add(key);
    records.push(record);
  }

  return records.slice(0, DATA_LIMIT);
}

function extractRadieApiRecords(payload) {
  const results = Array.isArray(payload?.Results) ? payload.Results : [];

  return results
    .map((item) => {
      const imageName = pickString(item?.ImageName) || pickString(item?.Description) || `photo-${item?.Id || 'unknown'}`;
      const playerId = item?.PlayerId ?? null;
      const capturedAt = pickString(item?.CreatedAt);

      return normalizeRecord({
        image_name: pickString(item?.Description) || imageName,
        account_username: playerId !== null && playerId !== undefined ? `player-${playerId}` : 'Unknown account',
        image_url: buildImageUrl(imageName),
        source: 'launcher.radie.app',
        captured_at: capturedAt || new Date().toISOString()
      }, 'launcher.radie.app');
    })
    .slice(0, DATA_LIMIT);
}

function extractExternalRecords(payload) {
  const queue = [payload];
  const collected = [];
  const seen = new WeakSet();

  while (queue.length) {
    const current = queue.shift();

    if (!current || typeof current !== 'object') {
      continue;
    }

    if (seen.has(current)) {
      continue;
    }
    seen.add(current);

    if (Array.isArray(current)) {
      current.forEach((item) => queue.push(item));
      continue;
    }

    if (isCandidateRecord(current)) {
      collected.push(current);
    }

    for (const value of Object.values(current)) {
      if (value && typeof value === 'object') {
        queue.push(value);
      }
    }
  }

  return dedupeRecords(collected.map((record) => normalizeRecord(record, 'epicquest'))).slice(0, DATA_LIMIT);
}

async function fetchExternalPayload() {
  const url = `${EXTERNAL_API_BASE_URL}${EXTERNAL_API_PATH}`;
  const response = await fetch(url, {
    headers: {
      Accept: 'application/json'
    }
  });

  if (!response.ok) {
    throw new Error(`External API responded with ${response.status}`);
  }

  const rawText = await response.text();

  if (!rawText) {
    return {};
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return { raw: rawText };
  }
}

async function classifyImage(imageUrl) {
  const model = await nsfwModelPromise;
  if (!model || !imageUrl) {
    return null;
  }

  try {
    const response = await fetch(imageUrl);
    if (!response.ok) {
      return null;
    }

    const buffer = Buffer.from(await response.arrayBuffer());
    const tensor = tf.node.decodeImage(buffer, 3);

    try {
      const predictions = await model.classify(tensor);
      const nsfwClasses = ['Porn', 'Hentai', 'Sexy'];
      const nsfwScore = predictions
        .filter((prediction) => nsfwClasses.includes(prediction.className))
        .reduce((sum, prediction) => sum + prediction.probability, 0);

      return {
        nsfw_score: Number(nsfwScore.toFixed(4)),
        nsfw_flag: nsfwScore >= NSFW_THRESHOLD,
        nsfw_classifications: predictions.map((prediction) => ({
          className: prediction.className,
          probability: Number(prediction.probability.toFixed(4))
        }))
      };
    } finally {
      tensor.dispose();
    }
  } catch (error) {
    console.warn(`Unable to classify image ${imageUrl}:`, error.message);
    return null;
  }
}

async function enrichRecords(records) {
  if (!ENABLE_NSFWJS) {
    return records;
  }

  const enriched = [];
  for (const record of records) {
    const classification = await classifyImage(record.image_url);
    if (classification) {
      enriched.push({
        ...record,
        ...classification
      });
    } else {
      enriched.push(record);
    }
  }

  return enriched;
}

async function loadRecentItems(options = {}) {
  const searchTerm = typeof options.search === 'string' ? options.search.trim() : '';

  const storedItems = await queryStoredItems(searchTerm);
  if (storedItems.length) {
    return storedItems;
  }

  try {
    const syncedItems = await syncLatestRecords();
    if (syncedItems.length) {
      return syncedItems;
    }
  } catch (error) {
    console.warn('Failed to sync launcher feed:', error.message);
  }

  if (dataPool) {
    try {
      const result = await dataPool.query(DATA_QUERY);
      if (result.rows?.length) {
        return result.rows.map((row) => normalizeRecord(row, 'database'));
      }
    } catch (error) {
      console.warn('Failed to query fallback image_records:', error.message);
    }
  }

  return [];
}

app.post('/api/logout', (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE];
  if (token) {
    sessions.delete(token);
  }

  suppressAuthorizationHeader(req.headers.authorization);
  setAuthRealm(`Radstop-${crypto.randomBytes(8).toString('hex')}`);

  res.clearCookie(SESSION_COOKIE, cookieSecurityOptions);
  res.clearCookie(LOGOUT_COOKIE, cookieSecurityOptions);

  return res.json({ ok: true });
});

app.get('/logged-out', (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE];
  if (token) {
    sessions.delete(token);
  }

  suppressAuthorizationHeader(req.headers.authorization);
  setAuthRealm(`Radstop-${crypto.randomBytes(8).toString('hex')}`);
  res.clearCookie(SESSION_COOKIE, cookieSecurityOptions);
  res.clearCookie(LOGOUT_COOKIE, cookieSecurityOptions);
  return sendLogoutSuccessful(res);
});

app.get('/api/me', requireSession, (req, res) => {
  res.json({ ok: true, user: req.session.user });
});

app.get('/api/recent-images', requireSession, async (req, res) => {
  const search = typeof req.query.search === 'string' ? req.query.search : '';
  const items = await loadRecentItems({ search });

  return res.json({
    items,
    total: items.length
  });
});

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.get('/unauthorized.html', (req, res) => {
  sendUnauthorized(res);
});

app.use(authorizeRequest);
app.use(express.static(path.join(__dirname, 'dist')));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'dist', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Radstop backend listening on port ${PORT}`);
  if (DATA_SYNC_ENABLED && DATA_SYNC_ON_START) {
    syncLatestRecords().catch((error) => {
      console.warn('Initial launcher sync failed:', error.message);
    });
  }
});

if (DATA_SYNC_ENABLED) {
  setInterval(() => {
    syncLatestRecords().catch((error) => {
      console.warn('Periodic launcher sync failed:', error.message);
    });
  }, DATA_SYNC_INTERVAL_MS);
}
