const crypto = require("crypto");

function signInvoice(privateKey, data) {
  const s = crypto.createSign("SHA256");
  s.update(data);
  return s.sign(privateKey);
}

function newInvoiceKey() {
  return crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
}

module.exports = { signInvoice, newInvoiceKey };
