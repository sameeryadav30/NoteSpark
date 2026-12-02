'use strict';

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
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

// Resend Email API (HTTPS). This works on Render Free, unlike outbound SMTP.
const RESEND_API_KEY = (process.env.RESEND_API_KEY || '').trim();
const RESEND_FROM = (process.env.RESEND_FROM || 'onboarding@resend.dev').trim();
const emailOtpConfigured = Boolean(RESEND_API_KEY);

async function sendOtpEmail(to, otp) {
  if (!RESEND_API_KEY) {
    throw new Error('RESEND_API_KEY is not configured');
  }

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: RESEND_FROM,
      to: [to],
      subject: 'NoteSpark Email Verification Code (OTP)',
      html: `
        <div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;background:#080d1e;color:#f8fafc;border-radius:16px;">
          <h2 style="color:#22d3ee;margin-top:0;">NoteSpark Email Verification</h2>
          <p>Use this 6-digit OTP to verify your email address. It expires in 10 minutes:</p>
          <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;padding:16px;background:#0f172a;border:1px solid #334155;border-radius:12px;color:#38bdf8;margin:18px 0;">
            ${otp}
          </div>
          <p style="font-size:12px;color:#94a3b8;">If you didn't request this, you can safely ignore this email.</p>
        </div>
      `,
    }),
    signal: AbortSignal.timeout(15000),
  });

  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = result.message || result.name || `HTTP ${response.status}`;
    throw new Error(`Resend API error: ${detail}`);
  }
  return result;
}

// Simple in-memory rate limiter for OTP & AI routes
const rateBuckets = new Map();
function rateLimit(keyPrefix, maxHits, windowMs) {
  return (req, res, next) => {
    const key = `${keyPrefix}:${req.ip}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
    if (now > bucket.resetAt) {
      bucket.count = 0;
      bucket.resetAt = now + windowMs;
    }
    bucket.count += 1;
    rateBuckets.set(key, bucket);
    if (bucket.count > maxHits) {
      return res.status(429).json({ error: 'Too many requests. Please wait a minute and try again.' });
    }
    next();
  };
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session token.' });
  }
}

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── Health & Capability Status (Never exposes secrets) ───────────────────────
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    services: {
      emailOtp: emailOtpConfigured,
      geminiAi: Boolean(GEMINI_API_KEY),
      judge0Compiler: Boolean(JUDGE0_API_URL),
    },
  });
});

// ─── 1. Real Email OTP Signup ─────────────────────────────────────────────────
app.post('/api/auth/signup/request-otp', rateLimit('otp', 8, 10 * 60 * 1000), async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const name = String(req.body?.name || '').trim();

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    const users = readJson(USERS_FILE, {});
    if (users[email]) {
      return res.status(409).json({ error: 'Account already exists with this email. Please Login instead.' });
    }

    const otp = String(crypto.randomInt(100000, 999999));
    const passwordHash = await bcrypt.hash(password, 10);
    const otps = readJson(OTPS_FILE, {});
    otps[email] = {
      otpHash: await bcrypt.hash(otp, 8),
      passwordHash,
      name,
      expiresAt: Date.now() + 10 * 60 * 1000,
    };
    writeJson(OTPS_FILE, otps);

    if (emailOtpConfigured) {
      await sendOtpEmail(email, otp);
      return res.json({
        ok: true,
        delivery: 'email',
        message: `6-digit OTP sent to ${email}. Please check your inbox/spam.`,
      });
    } else {
      console.log(`\n[NoteSpark DEV OTP] Email: ${email} | OTP: ${otp} (valid 10 mins)\n`);
      return res.json({
        ok: true,
        delivery: 'console',
        message: 'Email provider is not configured. Check the server logs for the development OTP.',
      });
    }
  } catch (err) {
    console.error('OTP request error:', err);
    return res.status(500).json({ error: 'Could not send OTP. Check Resend API configuration and sender verification.' });
  }
});

app.post('/api/auth/signup/verify-otp', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const otp = String(req.body?.otp || '').trim();

    const otps = readJson(OTPS_FILE, {});
    const record = otps[email];
    if (!record) {
      return res.status(400).json({ error: 'No pending OTP found for this email. Request a new code.' });
    }
    if (Date.now() > record.expiresAt) {
      delete otps[email];
      writeJson(OTPS_FILE, otps);
      return res.status(400).json({ error: 'OTP expired. Please request a new code.' });
    }

    const valid = await bcrypt.compare(otp, record.otpHash);
    if (!valid) {
      return res.status(400).json({ error: 'Incorrect OTP. Please try again.' });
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

    const token = jwt.sign({ id: userId, email }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({
      ok: true,
      token,
      user: {
        id: userId,
        email,
        name: users[email].name,
        profession: users[email].profession,
        verified: true,
      },
    });
  } catch (err) {
    console.error('OTP verify error:', err);
    return res.status(500).json({ error: 'Verification failed.' });
  }
});

// ─── 2. Login & Profile ───────────────────────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    const users = readJson(USERS_FILE, {});
    const user = users[email];
    if (!user) {
      return res.status(401).json({ error: 'No account found with this email. Please Sign Up first.' });
    }
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      return res.status(401).json({ error: 'Incorrect password.' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        profession: user.profession,
        verified: true,
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Login failed.' });
  }
});

app.post('/api/auth/profile', authMiddleware, (req, res) => {
  const name = String(req.body?.name || '').trim();
  const profession = String(req.body?.profession || 'Student').trim();
  const users = readJson(USERS_FILE, {});
  const user = users[req.user.email];
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (name) user.name = name;
  if (profession) user.profession = profession;
  writeJson(USERS_FILE, users);
  res.json({
    ok: true,
    user: { id: user.id, email: user.email, name: user.name, profession: user.profession, verified: true },
  });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  const users = readJson(USERS_FILE, {});
  const user = users[req.user.email];
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({
    ok: true,
    user: { id: user.id, email: user.email, name: user.name, profession: user.profession, verified: true },
  });
});

// ─── 3. Secure Gemini AI Proxy (Explanation Evaluation + Follow-up + Tutor) ────
async function callGeminiJson(promptText) {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`;
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: promptText }] }],
      generationConfig: { responseMimeType: 'application/json', temperature: 0.35 },
    }),
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Gemini API ${resp.status}: ${errText}`);
  }
  const data = await resp.json();
  const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
  return JSON.parse(text);
}

app.post('/api/ai/evaluate-explanation', rateLimit('ai', 40, 60 * 1000), async (req, res) => {
  if (!GEMINI_API_KEY) {
    return res.json({ ok: false, fallback: true, reason: 'GEMINI_API_KEY not set in .env' });
  }
  try {
    const { topic, question, idealAnswer, userExplanation, submittedCode, codeEvalSummary, askedFollowUps } = req.body || {};
    const prompt = `
You are an expert technical interviewer evaluating a candidate's verbal/text explanation.
Topic: ${topic || 'Technical'}
Question: ${question || ''}
Reference Ideal Concepts: ${idealAnswer || ''}
${submittedCode ? `Candidate Submitted Code:\n${submittedCode}\nCode Evaluation Summary: ${codeEvalSummary || ''}` : ''}
Candidate Explanation:
"""
${userExplanation || ''}
"""
Already Asked Follow-up Questions (DO NOT repeat these): ${JSON.stringify(askedFollowUps || [])}

Evaluate technical accuracy, conceptual understanding, communication clarity, terminology, and (for DSA) whether the explanation matches the submitted code.
Return strictly valid JSON with this exact schema:
{
  "explanationScore": number (0-100),
  "communicationClarity": number (0-100),
  "technicalKnowledge": number (0-100),
  "relevance": "Relevant" | "Partially Relevant" | "Off-Topic / Missing",
  "detectedTerms": string[],
  "correctPoints": string[],
  "incorrectPoints": string[],
  "missingConcepts": string[],
  "suggestedImprovements": string[],
  "idealExplanation": string,
  "followUpQuestion": string (one specific, non-repeating adaptive follow-up question based on what the candidate missed or got wrong; empty string if answer is already complete)
}`;
    const aiResult = await callGeminiJson(prompt);
    return res.json({ ok: true, fallback: false, evaluation: aiResult });
  } catch (err) {
    console.error('Gemini evaluate error:', err.message);
    return res.json({ ok: false, fallback: true, reason: 'AI service fallback triggered.' });
  }
});

app.post('/api/ai/tutor', rateLimit('ai', 40, 60 * 1000), async (req, res) => {
  if (!GEMINI_API_KEY) {
    return res.json({ ok: false, fallback: true, reason: 'GEMINI_API_KEY not set in .env' });
  }
  try {
    const { noteText, userQuestion, mode } = req.body || {};
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`;
    const systemPrompt =
      mode === 'hinglish_tutor'
        ? 'You are a friendly zero-level Hinglish personal teacher. Explain simply using WHAT, WHY, HOW, WHERE and a real-life Indian analogy.'
        : 'Answer strictly grounded in the provided study notes. If something is outside the notes, label it [Extra Tip (Not in Original Notes)].';
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [
          {
            role: 'user',
            parts: [{ text: `${systemPrompt}\n\nNotes:\n${String(noteText || '').slice(0, 12000)}\n\nQuestion:\n${String(userQuestion || '')}` }],
          },
        ],
      }),
    });
    if (!resp.ok) throw new Error(`Gemini ${resp.status}`);
    const data = await resp.json();
    const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    return res.json({ ok: true, fallback: false, reply });
  } catch (err) {
    console.error('Gemini tutor error:', err.message);
    return res.json({ ok: false, fallback: true });
  }
});

// ─── 4. Real Code Compiler Proxy (Judge0) ─────────────────────────────────────
const JUDGE0_LANG_IDS = {
  cpp: 54,        // C++ (GCC 9.2.0)
  java: 62,       // Java (OpenJDK 13.0.1)
  python: 71,     // Python (3.8.1)
  javascript: 63, // Node.js (12.14.0)
};

app.post('/api/compiler/run', rateLimit('compiler', 30, 60 * 1000), async (req, res) => {
  try {
    const language = String(req.body?.language || 'cpp').toLowerCase();
    const sourceCode = String(req.body?.sourceCode || '');
    const stdin = String(req.body?.stdin || '');
    const languageId = JUDGE0_LANG_IDS[language];
    if (!languageId) return res.status(400).json({ error: 'Unsupported language.' });

    const headers = { 'Content-Type': 'application/json' };
    if (JUDGE0_API_KEY) headers['X-RapidAPI-Key'] = JUDGE0_API_KEY;
    if (JUDGE0_API_HOST) headers['X-RapidAPI-Host'] = JUDGE0_API_HOST;

    const resp = await fetch(`${JUDGE0_API_URL}/submissions?base64_encoded=false&wait=true`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        source_code: sourceCode,
        language_id: languageId,
        stdin,
      }),
    });
    if (!resp.ok) {
      return res.json({ ok: false, fallback: true });
    }
    const result = await resp.json();
    return res.json({
      ok: true,
      fallback: false,
      stdout: result.stdout || '',
      stderr: result.stderr || '',
      compileOutput: result.compile_output || '',
      status: result.status?.description || 'Completed',
      time: result.time,
      memory: result.memory,
    });
  } catch (err) {
    console.error('Judge0 proxy error:', err.message);
    return res.json({ ok: false, fallback: true });
  }
});

// ─── 5. User-Isolated Interview History & Recording Storage ───────────────────
app.get('/api/interviews/history', authMiddleware, (req, res) => {
  const file = path.join(INTERVIEWS_DIR, `${sanitizeId(req.user.id)}.json`);
  res.json({ ok: true, history: readJson(file, []) });
});

app.post('/api/interviews/save', authMiddleware, (req, res) => {
  const entry = req.body?.entry;
  if (!entry || !entry.id) return res.status(400).json({ error: 'Invalid interview entry.' });
  const file = path.join(INTERVIEWS_DIR, `${sanitizeId(req.user.id)}.json`);
  const list = readJson(file, []);
  const filtered = list.filter((item) => item.id !== entry.id);
  filtered.unshift({ ...entry, userId: req.user.email });
  writeJson(file, filtered.slice(0, 50));
  res.json({ ok: true });
});

app.delete('/api/interviews/:id', authMiddleware, (req, res) => {
  const id = String(req.params.id || '');
  const userDir = path.join(RECORDINGS_DIR, sanitizeId(req.user.id));
  const file = path.join(INTERVIEWS_DIR, `${sanitizeId(req.user.id)}.json`);
  const list = readJson(file, []);
  const target = list.find((item) => item.id === id);
  if (target?.serverRecordingFile) {
    const recPath = path.join(userDir, path.basename(target.serverRecordingFile));
    if (fs.existsSync(recPath)) fs.unlinkSync(recPath);
  }
  writeJson(file, list.filter((item) => item.id !== id));
  res.json({ ok: true });
});

app.post('/api/recordings/upload', authMiddleware, (req, res) => {
  try {
    const { interviewId, mimeType, base64Data } = req.body || {};
    if (!interviewId || !base64Data) return res.status(400).json({ error: 'Missing recording payload.' });
    const ext = String(mimeType || '').includes('video') ? 'webm' : 'webm';
    const userDir = path.join(RECORDINGS_DIR, sanitizeId(req.user.id));
    if (!fs.existsSync(userDir)) fs.mkdirSync(userDir, { recursive: true });
    const filename = `${sanitizeId(interviewId)}.${ext}`;
    const cleanB64 = String(base64Data).replace(/^data:[^;]+;base64,/, '');
    fs.writeFileSync(path.join(userDir, filename), Buffer.from(cleanB64, 'base64'));
    res.json({ ok: true, filename, url: `/api/recordings/${encodeURIComponent(filename)}` });
  } catch (err) {
    console.error('Recording upload error:', err);
    res.status(500).json({ error: 'Could not store recording.' });
  }
});

app.get('/api/recordings/:filename', authMiddleware, (req, res) => {
  const userDir = path.join(RECORDINGS_DIR, sanitizeId(req.user.id));
  const safeName = path.basename(String(req.params.filename || ''));
  const filePath = path.join(userDir, safeName);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Recording not found.' });
  res.sendFile(filePath);
});

app.listen(PORT, () => {
  console.log(`\nNoteSpark Full-Stack Server running at: http://localhost:${PORT}`);
  console.log(`- Email OTP Mode : ${emailOtpConfigured ? 'RESEND API (' + RESEND_FROM + ')' : 'DEV CONSOLE (add RESEND_API_KEY for real emails)'}`);
  console.log(`- Gemini AI Proxy: ${GEMINI_API_KEY ? 'ACTIVE (' + GEMINI_MODEL + ')' : 'LOCAL FALLBACK (add GEMINI_API_KEY in .env)'}`);
  console.log(`- Judge0 Proxy   : ${JUDGE0_API_URL}\n`);
});
