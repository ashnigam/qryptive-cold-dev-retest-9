// Session service crypto (retest 10 fixture).
const crypto = require('crypto');
const { createHash: digestOf, generateKeyPairSync: makePair } = require('crypto');
const jwt = require('jsonwebtoken');

const LEGACY_DIGEST = 'sha1';
const RSA_BITS = 2048;

function etag(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

function legacyFingerprint(body) {
  return crypto.createHash(LEGACY_DIGEST).update(body).digest('hex');
}

function aliasFingerprint(body) {
  return digestOf('sha1').update(body).digest('hex');
}

function contentId(body) {
  return crypto.createHash('sha256').update(body).digest('hex');
}

function newSigningKey() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: RSA_BITS });
}

function newBigSigningKey() {
  return makePair('rsa', { modulusLength: 4096 });
}

function newCurveKey() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function newEdwardsKey() {
  return crypto.generateKeyPairSync('ed25519');
}

function newPostQuantumKey() {
  return crypto.generateKeyPairSync('ml-dsa-65');
}

function agreeClassic() {
  return crypto.createDiffieHellman(2048);
}

function agreeGroup() {
  return crypto.getDiffieHellman('modp14');
}

function agreeCurve() {
  return crypto.createECDH('secp384r1');
}

function agreeModern() {
  return crypto.generateKeyPairSync('x25519');
}

function mac(key, body) {
  return crypto.createHmac('sha256', key).update(body).digest('hex');
}

function weakMac(key, body) {
  return crypto.createHmac('md5', key).update(body).digest('hex');
}

function seal256(key, iv) {
  return crypto.createCipheriv('aes-256-gcm', key, iv);
}

function seal128(key, iv) {
  return crypto.createCipheriv('aes-128-gcm', key, iv);
}

function sealEcb(key) {
  return crypto.createCipheriv('aes-128-ecb', key, null);
}

function sealCbc(key, iv) {
  return crypto.createCipheriv('aes-256-cbc', key, iv);
}

function sealSingle(key, iv) {
  return crypto.createCipheriv('des-cbc', key, iv);
}

function sealTriple(key, iv) {
  return crypto.createCipheriv('des-ede3-cbc', key, iv);
}

function sealStream(key) {
  return crypto.createCipheriv('rc4', key, null);
}

function several(body) {
  return [crypto.createHash('md5').update(body), crypto.createHash('sha1').update(body), crypto.createSign('RSA-SHA256')];
}

function issueToken(claims, privatePem) {
  return jwt.sign(claims, privatePem, { algorithm: 'RS256' });
}

function issueSharedToken(claims, shared) {
  return jwt.sign(claims, shared, { algorithm: 'HS256' });
}

function readToken(token, publicPem) {
  return jwt.verify(token, publicPem, { algorithms: ['RS256', 'ES256'] });
}

module.exports = { etag, legacyFingerprint, aliasFingerprint, contentId, newSigningKey, newBigSigningKey, newCurveKey,
  newEdwardsKey, newPostQuantumKey, agreeClassic, agreeGroup, agreeCurve, agreeModern, mac, weakMac, seal256, seal128,
  sealEcb, sealCbc, sealSingle, sealTriple, sealStream, several, issueToken, issueSharedToken, readToken };
