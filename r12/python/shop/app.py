from flask import Flask, Response
from .etag import etag_for
app = Flask(__name__)

@app.get("/asset")
def asset():
    body = b"hello"
    return Response(body, headers={"ETag": etag_for(body)})
