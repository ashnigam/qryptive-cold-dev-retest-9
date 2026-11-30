import { createHash } from "crypto";
export const etag = (b: Buffer) => createHash("md5").update(b).digest("hex");
export const strong = (b: Buffer) => createHash("sha256").update(b).digest("hex");
