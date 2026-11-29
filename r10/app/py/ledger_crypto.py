"""Ledger service crypto helpers (retest 10 fixture)."""
import hashlib
import hashlib as hl
import hmac
import os
import ssl

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, padding, x25519
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from Crypto.Cipher import ARC4, DES, DES3
from Crypto.Cipher import AES as PyAES

DIGEST_NAME = "md5"
KEY_BITS = 2048


def etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()


def legacy_fingerprint(body: bytes) -> str:
    return hl.sha1(body).hexdigest()


def content_id(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def strong_id(body: bytes) -> str:
    return hashlib.sha3_256(body).hexdigest()


def digest_by_name(body: bytes) -> str:
    return hashlib.new(DIGEST_NAME, body).hexdigest()


def both_digests(body: bytes):
    return hashlib.md5(body).digest(), hashlib.sha1(body).digest(), hashlib.sha256(body).digest()


def new_signing_key():
    return rsa_mod.generate_private_key(public_exponent=65537, key_size=KEY_BITS)


def new_big_signing_key():
    return rsa_mod.generate_private_key(public_exponent=65537, key_size=4096)


def new_small_signing_key():
    return rsa_mod.generate_private_key(public_exponent=65537, key_size=1024)


def new_curve_key():
    return ec.generate_private_key(ec.SECP256R1())


def new_edwards_key():
    return ed25519.Ed25519PrivateKey.generate()


def sign_statement(key, statement: bytes) -> bytes:
    return key.sign(statement, padding.PKCS1v15(), hashes.SHA256())


def sign_statement_curve(key, statement: bytes) -> bytes:
    return key.sign(statement, ec.ECDSA(hashes.SHA256()))


def agree_classic():
    params = dh.generate_parameters(generator=2, key_size=2048)
    return params.generate_private_key()


def agree_curve(peer_public):
    mine = ec.generate_private_key(ec.SECP384R1())
    return mine.exchange(ec.ECDH(), peer_public)


def agree_modern(peer_public):
    mine = x25519.X25519PrivateKey.generate()
    return mine.exchange(peer_public)


def mac(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def weak_mac(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.md5).hexdigest()


def seal_256(key: bytes, nonce: bytes, body: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, body, None)


def seal_128():
    key = AESGCM.generate_key(bit_length=128)
    return AESGCM(key)


def seal_chacha(key: bytes, nonce: bytes, body: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, body, None)


def seal_blocks_ecb(key: bytes, body: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(body) + enc.finalize()


def seal_blocks_cbc(key: bytes, iv: bytes, body: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(body) + enc.finalize()


def seal_legacy_single(key: bytes, body: bytes) -> bytes:
    return DES.new(key, DES.MODE_ECB).encrypt(body)


def seal_legacy_triple(key: bytes, iv: bytes, body: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC, iv).encrypt(body)


def seal_legacy_stream(key: bytes, body: bytes) -> bytes:
    return ARC4.new(key).encrypt(body)


def seal_pycryptodome(key: bytes, nonce: bytes, body: bytes):
    return PyAES.new(key, PyAES.MODE_GCM, nonce=nonce).encrypt_and_digest(body)


def old_listener():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    return ctx


def floor_listener():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    return ctx


def modern_listener():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def export_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def random_bytes() -> bytes:
    return os.urandom(32)


def export_digest(body: bytes) -> str:
    return hashlib.sha1(body).hexdigest()
