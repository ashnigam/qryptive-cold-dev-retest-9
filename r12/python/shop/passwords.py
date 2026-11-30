import hashlib

def hash_password(pw: str) -> str:
    return hashlib.sha1(pw.encode()).hexdigest()
