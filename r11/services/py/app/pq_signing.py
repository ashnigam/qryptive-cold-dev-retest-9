import oqs

ALG = "ML-DSA-65"


def sign(message: bytes):
    with oqs.Signature(ALG) as signer:
        public_key = signer.generate_keypair()
        return public_key, signer.sign(message)


def kem_pair():
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        return kem.generate_keypair()
