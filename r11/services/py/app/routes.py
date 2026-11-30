from flask import Flask, jsonify, request

from .models import Order

app = Flask(__name__)


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/orders/<int:order_id>")
def get_order(order_id):
    return jsonify(id=order_id, page=request.args.get("page", 1))
