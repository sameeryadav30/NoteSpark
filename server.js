'use strict';

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ─── Load .env without requiring external dotenv package ──────────────────────
function loadEnvFile() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}
loadEnvFile();

let nodemailer = null;
try {
  nodemailer = require('nodemailer');
} catch {
  // Optional: only needed when SMTP_USER & SMTP_PASS are configured for real email sending
}

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'notespark_dev_secret_change_me_in_prod';
const GEMINI_API_KEY = (process.env.GEMINI_API_KEY || '').trim();
const GEMINI_MODEL = (process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim();
const JUDGE0_API_URL = (process.env.JUDGE0_API_URL || 'https://ce.judge0.com').replace(/\/+$/, '');
const JUDGE0_API_KEY = (process.env.JUDGE0_API_KEY || '').trim();
const JUDGE0_API_HOST = (process.env.JUDGE0_API_HOST || '').trim();

const DATA_DIR = path.join(__dirname, 'data');
const INTERVIEWS_DIR = path.join(DATA_DIR, 'interviews');
const RECORDINGS_DIR = path.join(DATA_DIR, 'recordings');
const PUBLIC_DIR = path.join(__dirname, 'public');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const OTPS_FILE = path.join(DATA_DIR, 'otps.json');

for (const dir of [DATA_DIR, INTERVIEWS_DIR, RECORDINGS_DIR]) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function readJson(file, fallback) {
  try {
    if (!fs.existsSync(file)) return fallback;
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJson(file, data) {
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function sanitizeId(str) {
  return String(str || '').toLowerCase().replace(/[^a-z0-9_.-]/g, '_');
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
}

// ─── Native Password Hashing & JWT (Zero external dependency) ─────────────────
function hashSecret(text) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(text), salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

function verifySecret(text, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const derived = crypto.scryptSync(String(text), salt, 32);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function b64url(input) {
  return Buffer.from(input).toString('base64url');
}

function signJwt(payload, expiresInSec = 7 * 24 * 3600) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + expiresInSec }));
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('Invalid token');
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  if (sig !== expected) throw new Error('Invalid signature');
  const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (parsed.exp && Math.floor(Date.now() / 1000) > parsed.exp) throw new Error('Token expired');
  return parsed;
}

// ─── Optional Nodemailer SMTP Transporter ─────────────────────────────────────
const smtpConfigured = Boolean(nodemailer && process.env.SMTP_USER && process.env.SMTP_PASS);
const transporter = smtpConfigured
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST || 'smtp.gmail.com',
      port: Number(process.env.SMTP_PORT) || 587,
      secure: String(process.env.SMTP_SECURE || 'false') === 'true',
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    })
  : null;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webm': 'video/webm',
  '.wav': 'audio/wav',
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  });
  res.end(JSON.stringify(data));
}

function readBodyJson(req, limitBytes = 50 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getAuthUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) return null;
  try {
    return verifyJwt(token);
  } catch {
    return null;
  }
}

const rateBuckets = new Map();
function isRateLimited(prefix, ip, maxHits, windowMs) {
  const key = `${prefix}:${ip || 'local'}`;
  const now = Date.now();
  const b = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > b.resetAt) {
    b.count = 0;
    b.resetAt = now + windowMs;
  }
  b.count += 1;
  rateBuckets.set(key, b);
  return b.count > maxHits;
}

const JUDGE0_LANG_IDS = { cpp: 54, java: 62, python: 71, javascript: 63 };

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    });
    return res.end();
  }

  const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = reqUrl.pathname;

  try {
    // ─── API Routes ──────────────────────────────────────────────────────────
    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        services: {
          smtpEmailOtp: smtpConfigured,
          geminiAi: Boolean(GEMINI_API_KEY),
          judge0Compiler: Boolean(JUDGE0_API_URL),
        },
      });
    }

    if (pathname === '/api/auth/signup/request-otp' && req.method === 'POST') {
      if (isRateLimited('otp', req.socket.remoteAddress, 10, 10 * 60 * 1000)) {
        return sendJson(res, 429, { error: 'Too many OTP requests. Wait a minute and try again.' });
      }
      const body = await readBodyJson(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const name = String(body.name || '').trim();

      if (!isValidEmail(email)) return sendJson(res, 400, { error: 'Please enter a valid email address.' });
      if (password.length < 6) return sendJson(res, 400, { error: 'Password must be at least 6 characters.' });

      const users = readJson(USERS_FILE, {});
      if (users[email]) return sendJson(res, 409, { error: 'Account already exists. Please Login instead.' });

      const otp = String(crypto.randomInt(100000, 999999));
      const otps = readJson(OTPS_FILE, {});
      otps[email] = {
        otpHash: hashSecret(otp),
        passwordHash: hashSecret(password),
        name,
        expiresAt: Date.now() + 10 * 60 * 1000,
      };
      writeJson(OTPS_FILE, otps);

      if (transporter) {
        await transporter.sendMail({
          from: process.env.SMTP_FROM || process.env.SMTP_USER,
          to: email,
          subject: 'NoteSpark Email Verification Code (OTP)',
          html: `<div style="font-family:Arial,sans-serif;padding:24px;background:#080d1e;color:#fff;border-radius:12px;">
            <h2 style="color:#22d3ee;">NoteSpark Email Verification</h2>
            <p>Your 6-digit verification code (valid 10 minutes):</p>
            <div style="font-size:32px;font-weight:bold;letter-spacing:8px;color:#38bdf8;margin:16px 0;">${otp}</div>
          </div>`,
        });
        return sendJson(res, 200, { ok: true, delivery: 'email', message: `6-digit OTP sent to ${email}.` });
      }
      console.log(`\n[NoteSpark DEV OTP] Email: ${email} | OTP: ${otp} (valid 10 mins)\n`);
      return sendJson(res, 200, {
        ok: true,
        delivery: 'console',
        message: 'SMTP not configured in .env yet — check your VS Code terminal for the 6-digit OTP.',
      });
    }

    if (pathname === '/api/auth/signup/verify-otp' && req.method === 'POST') {
      const body = await readBodyJson(req);
      const email = String(body.email || '').trim().toLowerCase();
      const otp = String(body.otp || '').trim();

      const otps = readJson(OTPS_FILE, {});
      const record = otps[email];
      if (!record) return sendJson(res, 400, { error: 'No pending OTP found. Please request a new code.' });
      if (Date.now() > record.expiresAt) {
        delete otps[email];
        writeJson(OTPS_FILE, otps);
        return sendJson(res, 400, { error: 'OTP expired. Please request a new code.' });
      }
      if (!verifySecret(otp, record.otpHash)) {
        return sendJson(res, 400, { error: 'Incorrect OTP. Please try again.' });
      }

      const users = readJson(USERS_FILE, {});
      const userId = sanitizeId(email);
      users[email] = {
        id: userId,
        email,
        name: record.name || email.split('@')[0],
        profession: 'Student',
        passwordHash: record.passwordHash,
        verified: true,
        createdAt: new Date().toISOString(),
      };
      writeJson(USERS_FILE, users);
      delete otps[email];
      writeJson(OTPS_FILE, otps);

      const token = signJwt({ id: userId, email });
      return sendJson(res, 200, {
        ok: true,
        token,
        user: { id: userId, email, name: users[email].name, profession: users[email].profession, verified: true },
      });
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
      const body = await readBodyJson(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const users = readJson(USERS_FILE, {});
      const user = users[email];
      if (!user || !verifySecret(password, user.passwordHash)) {
        return sendJson(res, 401, { error: 'Invalid email or password.' });
      }
      const token = signJwt({ id: user.id, email: user.email });
      return sendJson(res, 200, {
        ok: true,
        token,
        user: { id: user.id, email: user.email, name: user.name, profession: user.profession, verified: true },
      });
    }

    if (pathname === '/api/auth/profile' && req.method === 'POST') {
      const auth = getAuthUser(req);
      if (!auth) return sendJson(res, 401, { error: 'Authentication required.' });
      const body = await readBodyJson(req);
      const users = readJson(USERS_FILE, {});
      const user = users[auth.email];
      if (!user) return sendJson(res, 404, { error: 'User not found.' });
      if (body.name) user.name = String(body.name).trim();
      if (body.profession) user.profession = String(body.profession).trim();
      writeJson(USERS_FILE, users);
      return sendJson(res, 200, {
        ok: true,
        user: { id: user.id, email: user.email, name: user.name, profession: user.profession, verified: true },
      });
    }

    if (pathname === '/api/ai/evaluate-explanation' && req.method === 'POST') {
      if (!GEMINI_API_KEY) return sendJson(res, 200, { ok: false, fallback: true });
      const body = await readBodyJson(req);
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`;
      const prompt = `Evaluate this ${body.topic || 'technical'} explanation for question "${body.question || ''}". Ideal: "${body.idealAnswer || ''}". Candidate said: "${body.userExplanation || ''}". Return JSON with explanationScore, communicationClarity, technicalKnowledge, relevance, detectedTerms, correctPoints, incorrectPoints, missingConcepts, suggestedImprovements, idealExplanation, followUpQuestion.`;
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: prompt }] }], generationConfig: { responseMimeType: 'application/json' } }),
      });
      if (!resp.ok) return sendJson(res, 200, { ok: false, fallback: true });
      const data = await resp.json();
      const parsed = JSON.parse(data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}');
      return sendJson(res, 200, { ok: true, fallback: false, evaluation: parsed });
    }

    if (pathname === '/api/compiler/run' && req.method === 'POST') {
      const body = await readBodyJson(req);
      const languageId = JUDGE0_LANG_IDS[String(body.language || 'cpp').toLowerCase()];
      if (!languageId) return sendJson(res, 400, { error: 'Unsupported language.' });
      const headers = { 'Content-Type': 'application/json' };
      if (JUDGE0_API_KEY) headers['X-RapidAPI-Key'] = JUDGE0_API_KEY;
      if (JUDGE0_API_HOST) headers['X-RapidAPI-Host'] = JUDGE0_API_HOST;
      const resp = await fetch(`${JUDGE0_API_URL}/submissions?base64_encoded=false&wait=true`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ source_code: body.sourceCode || '', language_id: languageId, stdin: body.stdin || '' }),
      });
      if (!resp.ok) return sendJson(res, 200, { ok: false, fallback: true });
      const result = await resp.json();
      return sendJson(res, 200, {
        ok: true,
        fallback: false,
        stdout: result.stdout || '',
        stderr: result.stderr || '',
        compileOutput: result.compile_output || '',
        status: result.status?.description || 'Completed',
      });
    }

    if (pathname === '/api/interviews/history' && req.method === 'GET') {
      const auth = getAuthUser(req);
      if (!auth) return sendJson(res, 401, { error: 'Authentication required.' });
      const file = path.join(INTERVIEWS_DIR, `${sanitizeId(auth.id)}.json`);
      return sendJson(res, 200, { ok: true, history: readJson(file, []) });
    }

    if (pathname === '/api/interviews/save' && req.method === 'POST') {
      const auth = getAuthUser(req);
      if (!auth) return sendJson(res, 401, { error: 'Authentication required.' });
      const body = await readBodyJson(req);
      if (!body.entry?.id) return sendJson(res, 400, { error: 'Invalid interview entry.' });
      const file = path.join(INTERVIEWS_DIR, `${sanitizeId(auth.id)}.json`);
      const list = readJson(file, []).filter((i) => i.id !== body.entry.id);
      list.unshift({ ...body.entry, userId: auth.email });
      writeJson(file, list.slice(0, 50));
      return sendJson(res, 200, { ok: true });
    }

    // ─── Static Files (public/index.html) ────────────────────────────────────
    const safeRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const filePath = path.resolve(PUBLIC_DIR, safeRel);
    if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      const fallbackIndex = path.join(PUBLIC_DIR, 'index.html');
      if (fs.existsSync(fallbackIndex)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return fs.createReadStream(fallbackIndex).pipe(res);
      }
      res.writeHead(404);
      return res.end('Not Found');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  } catch (err) {
    console.error('Server error:', err);
    if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error.' });
  }
});

server.listen(PORT, () => {
  console.log(`\nNoteSpark Full-Stack Server running at: http://localhost:${PORT}`);
  console.log(`- Email OTP Mode : ${smtpConfigured ? 'REAL SMTP (' + process.env.SMTP_USER + ')' : 'DEV CONSOLE (OTP prints right here in terminal)'}`);
  console.log(`- Gemini AI Proxy: ${GEMINI_API_KEY ? 'ACTIVE (' + GEMINI_MODEL + ')' : 'LOCAL FALLBACK (add GEMINI_API_KEY in .env)'}`);
  console.log(`- Press Ctrl+C to stop.\n`);
});
