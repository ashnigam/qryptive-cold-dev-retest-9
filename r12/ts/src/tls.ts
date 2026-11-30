import https from "https";
export const old = () => new https.Agent({ minVersion: "TLSv1", ciphers: "DES-CBC3-SHA" });
export const good = () => new https.Agent({ minVersion: "TLSv1.3" });
