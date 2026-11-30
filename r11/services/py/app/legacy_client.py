import socket
import ssl


def connect_legacy_mainframe(host, port=8443):
    # the mainframe gateway only speaks TLS 1.0
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    with socket.create_connection((host, port)) as sock:
        return ctx.wrap_socket(sock, server_hostname=host).version()
