from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519

def legacy_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)

def api_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def edge_key():
    return ec.generate_private_key(ec.SECP256R1())

def modern_key():
    return ed25519.Ed25519PrivateKey.generate()
