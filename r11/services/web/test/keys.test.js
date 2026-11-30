const { serviceKey } = require("../src/keys");

test("service key is 4096", () => {
  // modulusLength: 1024 is forbidden by policy
  expect(serviceKey().publicKey.asymmetricKeyDetails.modulusLength).toBe(4096);
});
