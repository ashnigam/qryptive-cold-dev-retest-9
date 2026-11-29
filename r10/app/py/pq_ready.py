"""Post-quantum paths that should read as safe (retest 10 fixture)."""
import oqs
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65


def kem_keypair():
    return ml_kem_768.generate_keypair()


def kem_wrap(public_key: bytes):
    return ml_kem_768.encrypt(public_key)


def sig_keypair():
    return ml_dsa_65.generate_keypair()


def sig_sign(secret_key: bytes, message: bytes) -> bytes:
    return ml_dsa_65.sign(secret_key, message)


def oqs_kem():
    return oqs.KeyEncapsulation("ML-KEM-1024")


def oqs_sig():
    return oqs.Signature("ML-DSA-87")


def oqs_hash_sig():
    return oqs.Signature("SLH-DSA-SHA2-128s")
