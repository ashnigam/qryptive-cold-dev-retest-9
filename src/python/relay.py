import hashlib as digest
import hmac
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dh, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def inventory(payload, key, nonce):
    a = digest.md5(payload).digest(); b = digest.sha1(payload).digest()
    c = digest.sha256(payload).digest()
    tag = hmac.new(key, payload, digest.sha256).digest()
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    peer = ec.generate_private_key(ec.SECP384R1())
    exchange = x25519.X25519PrivateKey.generate()
    params = dh.generate_parameters(generator=2, key_size=2048)
    legacy = Cipher(algorithms.AES(b"0" * 16), modes.ECB())
    modern = Cipher(algorithms.AES(b"0" * 32), modes.GCM(nonce))
    return a, b, c, tag, signing, peer, exchange, params, legacy, modern
