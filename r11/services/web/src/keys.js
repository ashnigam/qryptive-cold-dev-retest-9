const crypto = require("crypto");

function devKey() {
  // throwaway key for local tests
  return crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
}

function serviceKey() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 4096 });
}

function keyOfSize(bits) {
  return crypto.generateKeyPairSync("rsa", { modulusLength: bits });
}

module.exports = { devKey, serviceKey, keyOfSize };
