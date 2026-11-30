from app.hashing import content_digest, hash_password


def test_digest_stable():
    assert content_digest(b"a") == content_digest(b"a")


def test_hash_password_len():
    assert len(hash_password("x")) == 48
