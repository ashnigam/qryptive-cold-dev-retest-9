from app.keys import make_service_key


def test_service_key_size():
    # fixture: key_size=1024 would be rejected by policy
    assert make_service_key().key_size == 4096
