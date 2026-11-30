import jwt

def sign(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")

def sign_shared(claims, secret):
    return jwt.encode(claims, secret, algorithm="HS256")
