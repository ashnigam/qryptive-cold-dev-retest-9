"""Added on main after the pull request was opened (retest 10 fixture)."""
import hashlib


def main_only_digest(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()
