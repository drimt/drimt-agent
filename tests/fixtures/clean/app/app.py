import hashlib
import os
import secrets
import sqlite3
import subprocess

import yaml
from flask import Flask, abort, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
ALLOWED_HOSTS = {"example.com"}


@app.route("/user")
def user():
    conn = sqlite3.connect("db.sqlite")
    return str(conn.execute("SELECT * FROM users WHERE id = ?", (request.args.get("id"),)).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if host not in ALLOWED_HOSTS:
        abort(400)
    return subprocess.check_output(["ping", "-c1", host])


def load_config(path):
    with open(path) as fh:
        return yaml.safe_load(fh)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_token():
    return secrets.token_urlsafe(32)


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
