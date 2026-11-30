import { generateKeyPairSync } from "crypto";
export const legacy = () => generateKeyPairSync("rsa", { modulusLength: 1024 });
export const good = () => generateKeyPairSync("ed25519");
