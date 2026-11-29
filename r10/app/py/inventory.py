"""Ordinary warehouse code. Nothing here is cryptography (retest 10 fixture)."""
import base64
import json
from dataclasses import dataclass

PRIMARY_KEY = "sku_id"
SECRET_SANTA_BUDGET = 25
TOKEN_BUCKET_RATE = 10
CERT_OF_ORIGIN_REQUIRED = True
SSH_KEY_PATH = "/home/deploy/.ssh/id_rsa"
TLS_CERT_PATH = "/etc/ssl/certs/warehouse.pem"
PRIVATE_KEY_FILE = "config/keys/warehouse.key"
HELP_TEXT = "Run ssh-keygen -t ed25519 and paste the public key into the portal."
ONE_PIXEL_PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
OPAQUE_BLOB = "TG9yZW0gaXBzdW0gZG9sb3Igc2l0IGFtZXQsIGNvbnNlY3RldHVyIGFkaXBpc2NpbmcgZWxpdCwgc2VkIGRvIGVpdXNtb2QgdGVtcG9yIGluY2lkaWR1bnQgdXQgbGFib3JlIGV0IGRvbG9yZSBtYWduYSBhbGlxdWEu"


@dataclass
class Certificate:
    """A certificate of origin for a pallet, not an X.509 certificate."""
    pallet: str
    country: str
    signed_by: str


class TokenBucket:
    def __init__(self, rate: int):
        self.rate = rate
        self.tokens = rate

    def take(self, token_count: int = 1) -> bool:
        if self.tokens >= token_count:
            self.tokens -= token_count
            return True
        return False


def hash_key(row: dict) -> int:
    return hash((row[PRIMARY_KEY], row.get("bin")))


def group_by_key(rows, key):
    out = {}
    for row in rows:
        out.setdefault(row[key], []).append(row)
    return out


def decode_thumbnail() -> bytes:
    return base64.b64decode(ONE_PIXEL_PNG)


def rsa_score(reads: int, shipments: int, age_days: int) -> float:
    """RSA here means 'restock score average'."""
    return (reads + shipments) / max(age_days, 1)


def des_moines_depots(depots):
    return [d for d in depots if d["city"] == "Des Moines"]


def dump_secret_santa(pairs) -> str:
    return json.dumps({"secret_santa": pairs, "password_hint": "ask HR"})
