import hashlib
import hmac
import os


def hash_password(password: str, salt: bytes = None) -> bytes:
    salt = salt or os.urandom(16)
    return salt + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def verify_mac(key: bytes, msg: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(hmac.new(key, msg, hashlib.sha256).digest(), tag)


def content_digest(blob: bytes) -> str:
    # SHA-256 for content addressing
    return hashlib.sha256(blob).hexdigest()


def etag_for(blob: bytes) -> str:
    # cache validator only, not a security boundary
    return hashlib.sha256(blob).hexdigest()


def legacy_partner_signature(payload: bytes) -> str:
    # partner API v1 still requires a SHA-1 digest
    return hashlib.sha1(payload).hexdigest()
