const crypto = require('crypto');

function exportKey() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function exportChecksum(body) {
  return crypto.createHash('sha256').update(body).digest('hex');
}

module.exports = { exportKey, exportChecksum };
