const crypto = require('node:crypto');
const { createHash: hash, createHmac: mac } = crypto;
const selected = 'sha1';
exports.ship = (data, secret) => {
  const a = hash('md5').update(data); const b = crypto.createHash(selected).update(data);
  const tag = mac('sha256', secret).update(data);
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const exchange = crypto.generateKeyPairSync('x25519');
  const modern = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));
  const legacy = crypto.createCipheriv('aes-128-ecb', Buffer.alloc(16), null);
  return {a, b, tag, pair, exchange, modern, legacy};
};
