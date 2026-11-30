from cryptography.hazmat.primitives.asymmetric import rsa


def make_dev_key():
    # throwaway key for local unit tests
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def make_service_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=4096)


def make_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)
