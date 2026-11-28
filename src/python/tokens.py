import jwt
from jwcrypto import jwe, jwk
from signxml import XMLSigner
from tpm2_pytss import ESAPI, TPM2_ALG
import boto3

def sign(payload, key):
    token = jwt.encode(payload, key, algorithm="RS256")
    mac = jwt.encode(payload, key, algorithm="HS256")
    envelope = jwe.JWE(b"cargo", protected={"alg": "RSA-OAEP-256", "enc": "A256GCM"})
    xml = XMLSigner(signature_algorithm="rsa-sha256", digest_algorithm="sha256")
    ctx = ESAPI()
    primary = ctx.create_primary(None, "rsa2048")
    result = boto3.client("kms").sign(KeyId="alias/harbor-disposable", Message=b"cargo", SigningAlgorithm="RSASSA_PSS_SHA_256")
    return token, mac, envelope, xml, primary, result
