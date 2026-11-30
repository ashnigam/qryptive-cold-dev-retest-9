import hashlib

def etag_for(body: bytes) -> str:
    # cache validator for static assets
    return '"' + hashlib.sha1(body).hexdigest() + '"'

def strong_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()
