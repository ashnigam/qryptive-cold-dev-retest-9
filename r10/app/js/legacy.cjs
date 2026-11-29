const forge = require('node-forge');
const CryptoJS = require('crypto-js');

exports.forgeKey = () => forge.pki.rsa.generateKeyPair({ bits: 2048 });
exports.forgeDigest = (body) => forge.md.sha1.create().update(body).digest().toHex();
exports.oldSeal = (body, key) => CryptoJS.TripleDES.encrypt(body, key).toString();
exports.goodSeal = (body, key) => CryptoJS.AES.encrypt(body, key).toString();
