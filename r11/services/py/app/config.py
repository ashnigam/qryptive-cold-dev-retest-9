import os

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://orders@db/orders")
TLS_CERT_PATH = os.environ.get("TLS_CERT_PATH", "/etc/ssl/certs/acme.crt")
TLS_KEY_PATH = os.environ.get("TLS_KEY_PATH", "/etc/ssl/private/acme.key")
PAGE_SIZE = 50
