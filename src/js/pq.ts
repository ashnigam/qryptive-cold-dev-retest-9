import { generateKeyPairSync, sign } from 'node:crypto';
const pair = generateKeyPairSync('ml-dsa-65');
const kem = generateKeyPairSync('ml-kem-768');
const signature = sign(null, Buffer.from('cargo'), pair.privateKey);
