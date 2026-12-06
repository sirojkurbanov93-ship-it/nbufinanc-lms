const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const PORT = Number(process.env.PORT || 8000);
const HOST = process.env.HOST || '127.0.0.1';
const SESSION_DAYS = 14;
const COOKIE_NAME = 'nbu_lms_session';
const MAX_BODY = 16 * 1024;
const MIME = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'lms.sqlite'));
db.exec(`
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
`);
db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());

const insertUser = db.prepare('INSERT INTO users (name, email, salt, password_hash) VALUES (?, ?, ?, ?)');
const findUser = db.prepare('SELECT id, name, email, salt, password_hash FROM users WHERE email = ?');
const addSession = db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)');
const findSession = db.prepare(`SELECT users.id, users.name, users.email FROM sessions
  JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ?`);
const deleteSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');

function json(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(body);
}

function cookieOptions(maxAge) {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`;
}

function cookieValue(header, name) {
  for (const part of (header || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return '';
}

function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => err ? reject(err) : resolve(key.toString('hex')));
  });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (Buffer.byteLength(data) > MAX_BODY) {
        reject(Object.assign(new Error('Слишком большой запрос.'), { status: 413 }));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); }
      catch { reject(Object.assign(new Error('Некорректные данные формы.'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

function startSession(userId, res) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expiresAt = Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  addSession.run(tokenHash(token), userId, expiresAt);
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 24 * 60 * 60}${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
}

function currentUser(req) {
  const token = cookieValue(req.headers.cookie, COOKIE_NAME);
  if (!token) return null;
  return findSession.get(tokenHash(token), Date.now()) || null;
}

async function handleApi(req, res, url) {
  if (url.pathname === '/api/me' && req.method === 'GET') {
    const user = currentUser(req);
    return user ? json(res, 200, { user: { name: user.name, email: user.email } }) : json(res, 401, { error: 'Требуется вход в аккаунт.' });
  }

  if (url.pathname === '/api/logout' && req.method === 'POST') {
    const token = cookieValue(req.headers.cookie, COOKIE_NAME);
    if (token) deleteSession.run(tokenHash(token));
    return json(res, 200, { ok: true }, { 'Set-Cookie': cookieOptions(0) });
  }

  if (!['/api/register', '/api/login'].includes(url.pathname) || req.method !== 'POST') {
    return json(res, 404, { error: 'Маршрут не найден.' });
  }

  const body = await readJson(req);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json(res, 400, { error: 'Укажите корректный адрес электронной почты.' });
  if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'Пароль должен содержать от 8 до 128 символов.' });

  if (url.pathname === '/api/register') {
    const name = String(body.name || '').trim().replace(/\s+/g, ' ');
    if (name.length < 2 || name.length > 100) return json(res, 400, { error: 'Укажите имя от 2 до 100 символов.' });
    if (body.acceptTerms !== true) return json(res, 400, { error: 'Для регистрации примите условия использования.' });
    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = await hashPassword(password, salt);
    let result;
    try { result = insertUser.run(name, email, salt, passwordHash); }
    catch (error) {
      if (String(error.message).includes('UNIQUE')) return json(res, 409, { error: 'Аккаунт с таким адресом электронной почты уже существует.' });
      throw error;
    }
    const userId = Number(result.lastInsertRowid);
    startSession(userId, res);
    return json(res, 201, { user: { name, email } });
  }

  const user = findUser.get(email);
  if (!user) return json(res, 401, { error: 'Неверный адрес почты или пароль.' });
  const candidate = Buffer.from(await hashPassword(password, user.salt), 'hex');
  const actual = Buffer.from(user.password_hash, 'hex');
  if (candidate.length !== actual.length || !crypto.timingSafeEqual(candidate, actual)) {
    return json(res, 401, { error: 'Неверный адрес почты или пароль.' });
  }
  startSession(user.id, res);
  return json(res, 200, { user: { name: user.name, email: user.email } });
}

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'Метод не поддерживается.' });
    const relativePath = url.pathname === '/' ? 'index.html' : decodeURIComponent(url.pathname.slice(1));
    const filePath = path.resolve(ROOT, relativePath);
    if (!filePath.startsWith(`${ROOT}${path.sep}`) && filePath !== path.join(ROOT, 'index.html')) return json(res, 403, { error: 'Доступ запрещён.' });
    const stat = await fs.promises.stat(filePath).catch(() => null);
    if (!stat?.isFile()) return json(res, 404, { error: 'Файл не найден.' });
    const type = MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': stat.size, 'Cache-Control': filePath.endsWith('index.html') ? 'no-store' : 'public, max-age=3600' });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  } catch (error) {
    if (!res.headersSent) json(res, error.status || 500, { error: error.status ? error.message : 'Внутренняя ошибка сервера.' });
    else res.destroy();
    if (!error.status) console.error(error);
  }
});

server.listen(PORT, HOST, () => console.log(`NBU Finance LMS запущен: http://${HOST}:${PORT}`));
process.on('SIGINT', () => { db.close(); server.close(() => process.exit(0)); });
process.on('SIGTERM', () => { db.close(); server.close(() => process.exit(0)); });

