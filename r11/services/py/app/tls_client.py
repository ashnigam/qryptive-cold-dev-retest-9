import ssl

import requests


def make_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def fetch_partner(url):
    return requests.get(url, timeout=10, verify=True)
