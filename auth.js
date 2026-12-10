/**
 * SentinelLog — Client-Side Authentication & Session Manager
 * Uses pure-JS SHA-256 hashing so authentication works identically on localhost and file://.
 */
(function (global) {
  'use strict';

  const SESSION_KEY = 'sentinellog_session_v1';
  const USERS_KEY = 'sentinellog_users_v1';
  const LOCK_KEY = 'sentinellog_lockout_v1';
  const MAX_FAILS = 5;
  const LOCK_DURATION_MS = 15000;

  // Pure-JS SHA-256 for consistent offline/HTTP/file:// verification
  function sha256(str) {
    const utf8 = unescape(encodeURIComponent(str));
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    const H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    const bytes = [];
    for (let i = 0; i < utf8.length; i++) bytes.push(utf8.charCodeAt(i));
    const bitLen = bytes.length * 8;
    bytes.push(0x80);
    while ((bytes.length % 64) !== 56) bytes.push(0);
    for (let i = 7; i >= 0; i--) bytes.push((bitLen / Math.pow(2, i * 8)) & 0xff);

    const w = new Array(64);
    for (let i = 0; i < bytes.length; i += 64) {
      for (let t = 0; t < 16; t++) {
        w[t] = (bytes[i + t * 4] << 24) | (bytes[i + t * 4 + 1] << 16) | (bytes[i + t * 4 + 2] << 8) | bytes[i + t * 4 + 3];
      }
      for (let t = 16; t < 64; t++) {
        const s0 = ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3);
        const s1 = ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + temp1) | 0;
        d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }

  // Built-in salted digests for default SOC accounts:
  // admin   / Admin@123
  // analyst / Analyst@123
  const DEFAULT_USERS = [
    {
      username: 'admin',
      role: 'Lead SOC Analyst',
      hash: sha256('sentinellog:admin:Admin@123')
    },
    {
      username: 'analyst',
      role: 'Security Analyst',
      hash: sha256('sentinellog:analyst:Analyst@123')
    }
  ];

  function loadCustomUsers() {
    try {
      const raw = localStorage.getItem(USERS_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (_) {
      return [];
    }
  }

  function getAllUsers() {
    const custom = loadCustomUsers();
    const map = new Map();
    for (const u of DEFAULT_USERS) map.set(u.username.toLowerCase(), u);
    for (const u of custom) {
      if (u && u.username && u.hash) {
        map.set(u.username.toLowerCase(), u);
      }
    }
    return map;
  }

  function getLockState() {
    try {
      const raw = localStorage.getItem(LOCK_KEY);
      if (!raw) return { fails: 0, lockedUntil: 0 };
      return JSON.parse(raw);
    } catch (_) {
      return { fails: 0, lockedUntil: 0 };
    }
  }

  function saveLockState(st) {
    try {
      localStorage.setItem(LOCK_KEY, JSON.stringify(st));
    } catch (_) {}
  }

  function getSession() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return parsed && parsed.username ? parsed : null;
    } catch (_) {
      return null;
    }
  }

  function login(username, password, remember) {
    const now = Date.now();
    const lock = getLockState();
    if (lock.lockedUntil && now < lock.lockedUntil) {
      const secs = Math.ceil((lock.lockedUntil - now) / 1000);
      return { ok: false, error: `Too many failed attempts. Try again in ${secs}s.` };
    }

    const uname = String(username || '').trim().toLowerCase();
    const pass = String(password || '');
    if (!uname || !pass) {
      return { ok: false, error: 'Enter both username and password.' };
    }

    const users = getAllUsers();
    const user = users.get(uname);
    const candidateHash = sha256(`sentinellog:${uname}:${pass}`);

    if (!user || user.hash !== candidateHash) {
      const fails = (lock.fails || 0) + 1;
      if (fails >= MAX_FAILS) {
        saveLockState({ fails: 0, lockedUntil: now + LOCK_DURATION_MS });
        return { ok: false, error: `Account temporarily locked for 15s after ${MAX_FAILS} failed attempts.` };
      }
      saveLockState({ fails, lockedUntil: 0 });
      return { ok: false, error: `Invalid username or password (${MAX_FAILS - fails} attempts remaining).` };
    }

    saveLockState({ fails: 0, lockedUntil: 0 });
    const session = {
      username: user.username,
      role: user.role || 'Security Analyst',
      loginAt: new Date().toISOString()
    };

    try {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
      const storage = remember ? localStorage : sessionStorage;
      storage.setItem(SESSION_KEY, JSON.stringify(session));
    } catch (_) {}

    return { ok: true, session };
  }

  function register(username, password, role) {
    const uname = String(username || '').trim().toLowerCase();
    const pass = String(password || '');
    const cleanRole = String(role || 'Security Analyst').trim() || 'Security Analyst';

    if (!/^[a-z0-9._-]{3,24}$/.test(uname)) {
      return { ok: false, error: 'Username must be 3–24 characters (letters, numbers, ., _, -).' };
    }
    if (pass.length < 6) {
      return { ok: false, error: 'Password must be at least 6 characters long.' };
    }

    const users = getAllUsers();
    if (users.has(uname)) {
      return { ok: false, error: `Account "${uname}" already exists.` };
    }

    const newUser = {
      username: uname,
      role: cleanRole,
      hash: sha256(`sentinellog:${uname}:${pass}`)
    };

    const custom = loadCustomUsers();
    custom.push(newUser);
    try {
      localStorage.setItem(USERS_KEY, JSON.stringify(custom));
    } catch (_) {
      return { ok: false, error: 'Could not save account to browser storage.' };
    }

    return login(uname, pass, false);
  }

  function logout() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
    } catch (_) {}
  }

  global.SentinelAuth = {
    sha256,
    getSession,
    login,
    register,
    logout
  };
})(typeof window !== 'undefined' ? window : globalThis);
