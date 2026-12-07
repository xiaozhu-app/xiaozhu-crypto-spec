import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const localLock = require('./local-lock.js');
const { sha256, hmacSha256, pbkdf2Sha256, chacha20Xor, utf8Encode } = localLock._internal;

// 1) 纯 JS SHA-256 / HMAC-SHA256 / PBKDF2-SHA256 与 OpenSSL 逐字节一致性核验
{
  const msg = utf8Encode('xiaozhu-crypto-audit-2026');
  const key = utf8Encode('audit-secret-key');
  const salt = utf8Encode('0123456789abcdef');
  assert.deepEqual(
    Buffer.from(sha256(msg)),
    crypto.createHash('sha256').update(msg).digest(),
    'SHA-256 must match OpenSSL byte-for-byte'
  );
  assert.deepEqual(
    Buffer.from(hmacSha256(key, msg)),
    crypto.createHmac('sha256', key).update(msg).digest(),
    'HMAC-SHA256 must match OpenSSL byte-for-byte'
  );
  assert.deepEqual(
    Buffer.from(pbkdf2Sha256(key, salt, 10000, 64)),
    crypto.pbkdf2Sync(key, salt, 10000, 64, 'sha256'),
    'PBKDF2-HMAC-SHA256 (10,000 iters, 64B) must match OpenSSL byte-for-byte'
  );
}

// 2) ChaCha20 对齐 RFC 8439 Section 2.4.2 官方测试向量
{
  const key = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
  const nonce = Buffer.from('000000000000004a00000000', 'hex');
  const plain = utf8Encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const expected = Buffer.from(
    '6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b' +
    'f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8' +
    '07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736' +
    '5af90bbf74a35be6b40b8eedf2785e42874d',
    'hex'
  );
  assert.deepEqual(Buffer.from(chacha20Xor(key, nonce, plain, 1)), expected, 'ChaCha20 must match RFC 8439 vector');
}

// 3) 端侧「私密口令锁」加解密往返、错口令拒绝、密文篡改检测
{
  const secret = '书房蓝色保单袋里放着重疾险纸质原件与备用钥匙。';
  const pass = 'my-private-pass-2026';
  const envelope = await localLock.encrypt(secret, pass);
  assert.equal(localLock.isLocked(envelope), true);
  assert.equal(envelope.includes('书房'), false, 'ciphertext must not leak plaintext');
  assert.equal(await localLock.decrypt(envelope, pass), secret);
  await assert.rejects(() => localLock.decrypt(envelope, 'wrong-pass-2026'), /口令不对/);
  const tampered = envelope.slice(0, -3) + (envelope.at(-3) === 'A' ? 'B' : 'A') + envelope.slice(-2);
  await assert.rejects(() => localLock.decrypt(tampered, pass), /口令不对/);
}

// 4) 双层离线备份格式（leave-to-you-backup/v1 + 内层私密口令锁）WebCrypto 独立解密核验
{
  const recoveryKey = await localLock.generateRecoveryKey();
  const lockedEntry = await localLock.encrypt('仅凭私密口令可读的条目', 'inner-pass-66');
  const backupPayload = {
    product: '小嘱',
    exportVersion: 2,
    exportedAt: '2026-12-06T00:00:00.000Z',
    profile: {
      version: 1,
      status: 'usable',
      sections: {
        medical: { items: [{ id: 'medical.basics.conditions', question: '药物过敏', answer: '青霉素过敏' }], note: '' },
        money: { items: [{ id: 'money.safe', question: '私密备注', answer: lockedEntry }], note: '' }
      }
    },
    deciders: []
  };

  // 外层：PBKDF2-SHA256 (310,000 次) + AES-256-GCM
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(recoveryKey, salt, 310000, 32, 'sha256');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(backupPayload), 'utf8'), cipher.final(), cipher.getAuthTag()]);

  // 用标准 WebCrypto 离线解开外层 + 用 local-lock 解开内层
  const material = await globalThis.crypto.subtle.importKey('raw', new TextEncoder().encode(recoveryKey), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plainBuf = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, encrypted);
  const restored = JSON.parse(new TextDecoder('utf-8').decode(plainBuf));
  assert.equal(restored.profile.sections.medical.items[0].answer, '青霉素过敏');
  assert.equal(await localLock.decrypt(restored.profile.sections.money.items[0].answer, 'inner-pass-66'), '仅凭私密口令可读的条目');
}

// 5) restore.html 严格 CSP（禁止联网、无 unsafe-inline、内联 script/style 哈希一致）与 .html/.json 双格式核验
{
  const html = fs.readFileSync(new URL('./restore.html', import.meta.url), 'utf8');
  const cspMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(cspMatch, 'restore.html must declare a meta Content-Security-Policy');
  const csp = cspMatch[1];
  assert.match(csp, /connect-src 'none'/, 'CSP must forbid all network requests');
  assert.doesNotMatch(csp, /unsafe-inline/, 'CSP must not allow unsafe-inline');

  const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(styleMatch && scriptMatch, 'restore.html must contain inline style and script');
  const styleHash = crypto.createHash('sha256').update(styleMatch[1], 'utf8').digest('base64');
  const scriptHash = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');
  assert.ok(csp.includes(`style-src 'sha256-${styleHash}'`), 'CSP style-src hash must match inline style');
  assert.ok(csp.includes(`script-src 'sha256-${scriptHash}'`), 'CSP script-src hash must match inline script');
  assert.match(html, /accept="\.html,\.htm,\.json/, 'restore.html must accept both .html and .json backups');
  assert.match(html, /xiaozhu-embedded-backup/, 'restore.html must support embedded HTML backup extraction');
}

console.log('ALL_CRYPTO_VERIFICATIONS_PASSED (SHA-256 / HMAC / PBKDF2 / RFC8439 ChaCha20 / AES-256-GCM / local-lock / restore.html CSP)');
