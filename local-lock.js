'use strict';
// 私密口令锁（客户端真加密，平台无法解密）。
// 协议：PBKDF2-HMAC-SHA256 (10000 次迭代) -> 32B ChaCha20 (RFC 8439) 密钥 + 32B HMAC-SHA256 认证密钥（Encrypt-then-MAC）。
// 信封格式：[小嘱口令锁:v1:<base64url(salt16 || nonce12 || tag32 || ciphertext)>]

const PREFIX = '[小嘱口令锁:v1:';
const SUFFIX = ']';
const DOMAIN = [120, 122, 45, 108, 111, 99, 107, 45, 118, 49]; // "xz-lock-v1"
const ITERATIONS = 10000;
const SALT_LEN = 16;
const NONCE_LEN = 12;
const TAG_LEN = 32;
const MIN_PASS = 6;
const MAX_PASS = 64;
const SESSION_PASS_TTL = 10 * 60 * 1000;
// 32 个无歧义字符（去掉 0/O/1/I），按 5 bit 均匀映射，16 位合计 80 bit 熵值。
const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const PREVIEW_PLACEHOLDER = '已加私密口令锁 · 需口令查看';

let sessionVault = null;
function rememberSessionPass(ownerId, pass, nowMs = Date.now()) {
  if (!ownerId || typeof pass !== 'string' || pass.length < MIN_PASS || pass.length > MAX_PASS) return;
  sessionVault = { ownerId: String(ownerId), pass, expiresAt: nowMs + SESSION_PASS_TTL };
}
function getSessionPass(ownerId, nowMs = Date.now()) {
  if (!sessionVault || !ownerId) return '';
  if (sessionVault.ownerId !== String(ownerId) || sessionVault.expiresAt <= nowMs) {
    if (sessionVault.expiresAt <= nowMs) sessionVault = null;
    return '';
  }
  return sessionVault.pass;
}
function clearSessionPass() { sessionVault = null; }

// ---- UTF-8 纯 JS 编解码（兼容全版本微信基础库） ----
function utf8Encode(str) {
  const s = String(str);
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return new Uint8Array(out);
}

function utf8Decode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const b0 = bytes[i++];
    if (b0 < 0x80) { out += String.fromCharCode(b0); continue; }
    if ((b0 & 0xe0) === 0xc0) {
      const b1 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0) {
      const b1 = bytes[i++], b2 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else {
      const b1 = bytes[i++], b2 = bytes[i++], b3 = bytes[i++];
      const cp = (((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) - 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

// ---- Base64url 纯 JS 编解码 ----
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64.length; i++) B64_MAP[B64.charCodeAt(i)] = i;

function b64urlEncode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64[n & 63];
  }
  return out;
}

function b64urlDecode(str) {
  if (typeof str !== 'string' || !str.length || (str.length % 4) === 1) return null;
  const out = new Uint8Array(Math.floor((str.length * 3) / 4));
  let pos = 0;
  for (let i = 0; i < str.length; i += 4) {
    const c0 = str.charCodeAt(i), c1 = str.charCodeAt(i + 1);
    const v0 = c0 < 128 ? B64_MAP[c0] : -1, v1 = c1 < 128 ? B64_MAP[c1] : -1;
    if (v0 < 0 || v1 < 0) return null;
    const has2 = i + 2 < str.length, has3 = i + 3 < str.length;
    const c2 = has2 ? str.charCodeAt(i + 2) : 0, c3 = has3 ? str.charCodeAt(i + 3) : 0;
    const v2 = has2 ? (c2 < 128 ? B64_MAP[c2] : -1) : 0;
    const v3 = has3 ? (c3 < 128 ? B64_MAP[c3] : -1) : 0;
    if (v2 < 0 || v3 < 0) return null;
    out[pos++] = (v0 << 2) | (v1 >> 4);
    if (has2) out[pos++] = ((v1 & 15) << 4) | (v2 >> 2);
    if (has3) out[pos++] = ((v2 & 3) << 6) | v3;
  }
  return out;
}

// ---- SHA-256 (FIPS 180-4) ----
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function sha256(msg) {
  const len = msg.length;
  const total = (((len + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const bitHi = Math.floor(len / 0x20000000);
  const bitLo = (len << 3) >>> 0;
  buf[total - 8] = (bitHi >>> 24) & 0xff;
  buf[total - 7] = (bitHi >>> 16) & 0xff;
  buf[total - 6] = (bitHi >>> 8) & 0xff;
  buf[total - 5] = bitHi & 0xff;
  buf[total - 4] = (bitLo >>> 24) & 0xff;
  buf[total - 3] = (bitLo >>> 16) & 0xff;
  buf[total - 2] = (bitLo >>> 8) & 0xff;
  buf[total - 1] = bitLo & 0xff;

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (hs[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (hs[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (hs[i] >>> 8) & 0xff;
    out[i * 4 + 3] = hs[i] & 0xff;
  }
  return out;
}

function hmacSha256(key, msg) {
  const k = key.length > 64 ? sha256(key) : key;
  const ipad = new Uint8Array(64 + msg.length);
  const opad = new Uint8Array(96);
  for (let i = 0; i < 64; i++) {
    const kb = i < k.length ? k[i] : 0;
    ipad[i] = kb ^ 0x36;
    opad[i] = kb ^ 0x5c;
  }
  ipad.set(msg, 64);
  opad.set(sha256(ipad), 64);
  return sha256(opad);
}

function pbkdf2Sha256(passwordBytes, salt, iterations, dkLen) {
  const blocks = Math.ceil(dkLen / 32);
  const out = new Uint8Array(blocks * 32);
  const seed = new Uint8Array(salt.length + 4);
  seed.set(salt);
  for (let b = 1; b <= blocks; b++) {
    seed[salt.length] = (b >>> 24) & 0xff;
    seed[salt.length + 1] = (b >>> 16) & 0xff;
    seed[salt.length + 2] = (b >>> 8) & 0xff;
    seed[salt.length + 3] = b & 0xff;
    let u = hmacSha256(passwordBytes, seed);
    const acc = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(passwordBytes, u);
      for (let j = 0; j < 32; j++) acc[j] ^= u[j];
    }
    out.set(acc, (b - 1) * 32);
  }
  return out.subarray(0, dkLen);
}

// ---- ChaCha20 (RFC 8439) ----
function rotl(v, n) { return ((v << n) | (v >>> (32 - n))) >>> 0; }
function readU32LE(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

function chachaBlock(key, counter, nonce) {
  const st = new Uint32Array(16);
  st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) st[4 + i] = readU32LE(key, i * 4);
  st[12] = counter >>> 0;
  st[13] = readU32LE(nonce, 0); st[14] = readU32LE(nonce, 4); st[15] = readU32LE(nonce, 8);

  const w = new Uint32Array(st);
  const qr = (a, b, c, d) => {
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl(w[d] ^ w[a], 16);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl(w[b] ^ w[c], 12);
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl(w[d] ^ w[a], 8);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl(w[b] ^ w[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (w[i] + st[i]) >>> 0;
    out[i * 4] = v & 0xff; out[i * 4 + 1] = (v >>> 8) & 0xff;
    out[i * 4 + 2] = (v >>> 16) & 0xff; out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

function chacha20Xor(key, nonce, input, initialCounter = 1) {
  const out = new Uint8Array(input.length);
  for (let off = 0, ctr = initialCounter; off < input.length; off += 64, ctr++) {
    const ks = chachaBlock(key, ctr, nonce);
    const n = Math.min(64, input.length - off);
    for (let i = 0; i < n; i++) out[off + i] = input[off + i] ^ ks[i];
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function computeTag(macKey, salt, nonce, ciphertext) {
  const buf = new Uint8Array(DOMAIN.length + salt.length + nonce.length + ciphertext.length);
  let pos = 0;
  buf.set(DOMAIN, pos); pos += DOMAIN.length;
  buf.set(salt, pos); pos += salt.length;
  buf.set(nonce, pos); pos += nonce.length;
  buf.set(ciphertext, pos);
  return hmacSha256(macKey, buf);
}

// ---- 加密级随机数 ----
function randomBytes(length) {
  if (typeof wx !== 'undefined' && typeof wx.getRandomValues === 'function') {
    return new Promise((resolve, reject) => {
      wx.getRandomValues({
        length,
        success: res => {
          const arr = res && res.randomValues ? new Uint8Array(res.randomValues) : null;
          if (arr && arr.length === length) resolve(arr);
          else reject(new Error('当前设备无法生成安全随机数'));
        },
        fail: () => reject(new Error('当前设备无法生成安全随机数'))
      });
    });
  }
  if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    const out = new Uint8Array(length);
    globalThis.crypto.getRandomValues(out);
    return Promise.resolve(out);
  }
  return Promise.reject(new Error('当前环境不支持安全随机数，无法加锁'));
}

// ---- 公开 API ----
function isLocked(text) {
  if (typeof text !== 'string') return false;
  const trimmed = text.trim();
  if (!trimmed.startsWith(PREFIX) || !trimmed.endsWith(SUFFIX)) return false;
  const body = trimmed.slice(PREFIX.length, -SUFFIX.length);
  const raw = b64urlDecode(body);
  return !!(raw && raw.length > SALT_LEN + NONCE_LEN + TAG_LEN);
}

function previewText(text, fallback = PREVIEW_PLACEHOLDER) {
  return isLocked(text) ? fallback : String(text || '');
}

async function encrypt(plaintext, passphrase, options = {}) {
  const maxLength = options.maxLength || 2000;
  const text = String(plaintext || '');
  const pass = String(passphrase || '');
  if (!text.trim()) throw new Error('请先写下内容，再加口令锁。');
  if (isLocked(text)) throw new Error('这项内容已经加了口令锁。');
  if (pass.length < MIN_PASS || pass.length > MAX_PASS) {
    throw new Error('私密口令需要 ' + MIN_PASS + '–' + MAX_PASS + ' 个字符。');
  }
  const plainBytes = utf8Encode(text);
  const salt = await randomBytes(SALT_LEN);
  const nonce = await randomBytes(NONCE_LEN);
  const keys = pbkdf2Sha256(utf8Encode(pass), salt, ITERATIONS, 64);
  const encKey = keys.subarray(0, 32);
  const macKey = keys.subarray(32, 64);
  const ciphertext = chacha20Xor(encKey, nonce, plainBytes, 1);
  const tag = computeTag(macKey, salt, nonce, ciphertext);

  const payload = new Uint8Array(SALT_LEN + NONCE_LEN + TAG_LEN + ciphertext.length);
  payload.set(salt, 0);
  payload.set(nonce, SALT_LEN);
  payload.set(tag, SALT_LEN + NONCE_LEN);
  payload.set(ciphertext, SALT_LEN + NONCE_LEN + TAG_LEN);

  const envelope = PREFIX + b64urlEncode(payload) + SUFFIX;
  if (envelope.length > maxLength) {
    throw new Error('加锁后超出单条长度上限，请精简到约 450 字以内再加锁。');
  }
  return envelope;
}

async function decrypt(envelope, passphrase) {
  const pass = String(passphrase || '');
  if (!pass) throw new Error('请输入私密口令。');
  if (!isLocked(envelope)) throw new Error('内容格式不是有效的口令锁密文。');
  const body = envelope.trim().slice(PREFIX.length, -SUFFIX.length);
  const raw = b64urlDecode(body);
  const salt = raw.subarray(0, SALT_LEN);
  const nonce = raw.subarray(SALT_LEN, SALT_LEN + NONCE_LEN);
  const tag = raw.subarray(SALT_LEN + NONCE_LEN, SALT_LEN + NONCE_LEN + TAG_LEN);
  const ciphertext = raw.subarray(SALT_LEN + NONCE_LEN + TAG_LEN);

  const keys = pbkdf2Sha256(utf8Encode(pass), salt, ITERATIONS, 64);
  const encKey = keys.subarray(0, 32);
  const macKey = keys.subarray(32, 64);
  const expected = computeTag(macKey, salt, nonce, ciphertext);
  if (!constantTimeEqual(tag, expected)) {
    throw new Error('口令不对，无法解锁。');
  }
  const plainBytes = chacha20Xor(encKey, nonce, ciphertext, 1);
  return utf8Decode(plainBytes);
}

async function generateRecoveryKey() {
  const bytes = await randomBytes(16);
  let raw = '';
  for (let i = 0; i < 16; i++) raw += RECOVERY_ALPHABET[bytes[i] & 31];
  return raw.slice(0, 4) + '-' + raw.slice(4, 8) + '-' + raw.slice(8, 12) + '-' + raw.slice(12, 16);
}

module.exports = {
  PREFIX, PREVIEW_PLACEHOLDER, MIN_PASS, MAX_PASS, SESSION_PASS_TTL,
  isLocked, previewText, encrypt, decrypt,
  rememberSessionPass, getSessionPass, clearSessionPass, generateRecoveryKey,
  _internal: { sha256, hmacSha256, pbkdf2Sha256, chacha20Xor, utf8Encode, utf8Decode, b64urlEncode, b64urlDecode }
};
