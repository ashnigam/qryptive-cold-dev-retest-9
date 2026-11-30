import jwt

HS_SECRET_ENV = "JWT_SECRET"


def issue_internal(claims, secret):
    return jwt.encode(claims, secret, algorithm="HS256")


def verify_partner(token, public_key_pem):
    # partner tokens are RS256 signed
    return jwt.decode(token, public_key_pem, algorithms=["RS256"])
