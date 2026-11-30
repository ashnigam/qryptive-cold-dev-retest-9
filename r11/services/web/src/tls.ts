import https from "https";

export const modernAgent = new https.Agent({ minVersion: "TLSv1.2" });

export const legacyAgent = new https.Agent({ secureProtocol: "TLSv1_method" });
