"""Tokens, SAML and cloud key-service calls (retest 10 fixture)."""
import boto3
import hvac
import jwt
from azure.identity import DefaultAzureCredential
from azure.keyvault.keys.crypto import CryptographyClient, SignatureAlgorithm
from google.cloud import kms
from jose import jwe
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from signxml import XMLSigner

ISSUER_ALG = "RS256"


def issue_access_token(claims: dict, private_pem: str) -> str:
    return jwt.encode(claims, private_pem, algorithm="RS256")


def issue_curve_token(claims: dict, private_pem: str) -> str:
    return jwt.encode(claims, private_pem, algorithm="ES384")


def issue_shared_token(claims: dict, shared: bytes) -> str:
    return jwt.encode(claims, shared, algorithm="HS256")


def issue_token_by_name(claims: dict, private_pem: str) -> str:
    return jwt.encode(claims, private_pem, algorithm=ISSUER_ALG)


def read_token(token: str, public_pem: str) -> dict:
    return jwt.decode(token, public_pem, algorithms=["RS256", "PS256"])


def wrap_claims(payload: bytes, public_pem: str) -> bytes:
    return jwe.encrypt(payload, public_pem, algorithm="RSA-OAEP", encryption="A256GCM")


def wrap_claims_direct(payload: bytes, shared: bytes) -> bytes:
    return jwe.encrypt(payload, shared, algorithm="dir", encryption="A256GCM")


def sign_assertion(xml: bytes, key: bytes, cert: bytes):
    signer = XMLSigner(signature_algorithm="rsa-sha1", digest_algorithm="sha1")
    return signer.sign(xml, key=key, cert=cert)


def sign_assertion_modern(xml: bytes, key: bytes, cert: bytes):
    signer = XMLSigner(signature_algorithm="rsa-sha256", digest_algorithm="sha256")
    return signer.sign(xml, key=key, cert=cert)


def saml_login(request_data: dict, settings: dict):
    auth = OneLogin_Saml2_Auth(request_data, settings)
    return auth.login(sign_algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1")


def kms_sign(digest: bytes) -> bytes:
    client = boto3.client("kms")
    out = client.sign(
        KeyId="arn:aws:kms:eu-west-1:111122223333:key/0d1f2a3b-r10-ledger",
        Message=digest,
        MessageType="DIGEST",
        SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256",
    )
    return out["Signature"]


def kms_data_key():
    client = boto3.client("kms")
    return client.generate_data_key(KeyId="alias/r10-ledger-data", KeySpec="AES_256")


def vault_sign(digest: bytes) -> bytes:
    credential = DefaultAzureCredential()
    client = CryptographyClient("https://r10-ledger.vault.azure.net/keys/statement-signing/abc123", credential)
    return client.sign(SignatureAlgorithm.rs256, digest).signature


def gcp_sign(digest: bytes) -> bytes:
    client = kms.KeyManagementServiceClient()
    name = "projects/r10/locations/europe/keyRings/ledger/cryptoKeys/statements/cryptoKeyVersions/1"
    return client.asymmetric_sign(request={"name": name, "digest": {"sha256": digest}}).signature


def transit_sign(payload_b64: str) -> str:
    client = hvac.Client(url="https://vault.r10.example:8200")
    out = client.secrets.transit.sign_data(name="ledger-rsa", hash_input=payload_b64, signature_algorithm="pkcs1v15")
    return out["data"]["signature"]
