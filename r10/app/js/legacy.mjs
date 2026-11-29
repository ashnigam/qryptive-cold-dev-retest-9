import { createHash, generateKeyPairSync } from 'node:crypto';

export const quickHash = (body) => createHash('md5').update(body).digest('hex');
export const pair = () => generateKeyPairSync('rsa', { modulusLength: 3072 });

// main moved
