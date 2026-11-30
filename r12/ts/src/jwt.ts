import jwt from "jsonwebtoken";
export const signRs = (c: object, k: string) => jwt.sign(c, k, { algorithm: "RS256" });
export const signHs = (c: object, s: string) => jwt.sign(c, s, { algorithm: "HS256" });
