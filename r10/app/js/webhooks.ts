// Webhook signing and token wrapping (retest 10 fixture).
import { createHash, createSign, constants, privateDecrypt } from 'node:crypto';
import { CompactEncrypt, SignJWT } from 'jose';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import * as tls from 'node:tls';
import https from 'node:https';

export async function subtleRsaKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function subtleCurveKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

export async function subtleAgree(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
}

export async function subtleAes(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function subtleDigest(body: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-1', body);
}

export function signWebhook(body: string, privatePem: string): string {
  return createSign('RSA-SHA1').update(body).sign(privatePem, 'base64');
}

export function unwrap(blob: Buffer, privatePem: string): Buffer {
  return privateDecrypt({ key: privatePem, padding: constants.RSA_PKCS1_PADDING }, blob);
}

export async function issue(claims: Record<string, unknown>, key: CryptoKey): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: 'ES256' }).sign(key);
}

export async function issueShared(claims: Record<string, unknown>, key: Uint8Array): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: 'HS512' }).sign(key);
}

export async function wrap(body: Uint8Array, key: CryptoKey): Promise<string> {
  return new CompactEncrypt(body).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(key);
}

export async function wrapCurve(body: Uint8Array, key: CryptoKey): Promise<string> {
  return new CompactEncrypt(body).setProtectedHeader({ alg: 'ECDH-ES+A256KW', enc: 'A256GCM' }).encrypt(key);
}

export function pqSign(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ml_dsa65.sign(secretKey, message);
}

export function pqEncapsulate(publicKey: Uint8Array) {
  return ml_kem768.encapsulate(publicKey);
}

export function oldServer(options: https.ServerOptions) {
  return https.createServer({ ...options, minVersion: 'TLSv1', ciphers: 'RC4-SHA:DES-CBC3-SHA' });
}

export function modernServer(options: tls.TlsOptions) {
  return tls.createServer({ ...options, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' });
}

export function cacheKey(body: string): string {
  return createHash('sha256').update(body).digest('hex');
}
