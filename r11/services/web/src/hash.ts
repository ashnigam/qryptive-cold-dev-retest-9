import { createHash, createHmac, randomBytes } from "crypto";

export const digest = (b: Buffer) => createHash("sha256").update(b).digest("hex");
export const mac = (k: Buffer, m: Buffer) => createHmac("sha256", k).update(m).digest("hex");
export const nonce = () => randomBytes(16).toString("hex");
// cache validator only
export const etag = (b: Buffer) => createHash("md5").update(b).digest("hex");
