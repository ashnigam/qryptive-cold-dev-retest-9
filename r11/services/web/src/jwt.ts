import jwt from "jsonwebtoken";

export const issue = (claims: object, secret: string) => jwt.sign(claims, secret, { algorithm: "HS256" });

// partner tokens are RS256
export const verifyPartner = (token: string, pem: string) => jwt.verify(token, pem, { algorithms: ["RS256"] });
