"""Keys held in a TPM or a PKCS#11 token (retest 10 fixture)."""
import pkcs11
from tpm2_pytss import ESAPI, TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE
from tpm2_pytss.constants import ESYS_TR, TPM2_ALG


def tpm_primary_rsa():
    with ESAPI() as esys:
        template = TPM2B_PUBLIC.parse("rsa2048:rsassa-sha256:null", objectAttributes="sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth")
        handle, public, _, _, _ = esys.create_primary(TPM2B_SENSITIVE_CREATE(), template, ESYS_TR.OWNER)
        return handle, public


def tpm_primary_ecc():
    with ESAPI() as esys:
        template = TPM2B_PUBLIC.parse("ecc256:ecdsa-sha256:null", objectAttributes="sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth")
        handle, public, _, _, _ = esys.create_primary(TPM2B_SENSITIVE_CREATE(), template, ESYS_TR.OWNER)
        return handle, public


def tpm_sign(esys, handle, digest):
    return esys.sign(handle, digest, in_scheme=TPM2_ALG.RSASSA, validation=None)


def token_keypair(session):
    return session.generate_keypair(pkcs11.KeyType.RSA, 2048, label="r10-hsm-signing", store=True)


def token_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(data, mechanism=pkcs11.Mechanism.SHA256_RSA_PKCS)
