from Crypto.Cipher import DES3, ARC4

def encrypt_legacy(key: bytes, data: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC).encrypt(data)

def rc4(key: bytes, data: bytes) -> bytes:
    return ARC4.new(key).encrypt(data)
