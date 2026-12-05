"""Intentionally vulnerable Flask app used by drimt tests."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import jwt
import requests
import yaml
from flask import Flask, redirect, request, send_file

app = Flask(__name__)
app.config["SECRET_KEY"] = "flask-secret-Zk82jd91"


@app.route("/user")
def user():
    conn = sqlite3.connect("db.sqlite")
    uid = request.args.get("id")
    return str(conn.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c1 " + host, shell=True)


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))


@app.route("/load", methods=["POST"])
def load():
    obj = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    return str(obj) + str(cfg)


@app.route("/fetch")
def fetch():
    return requests.get(request.args.get("url"), verify=False).text


@app.route("/download")
def download():
    return send_file(request.args.get("path"))


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def make_token():
    token = random.randint(100000, 999999)
    return token


def decode(tok):
    return jwt.decode(tok, options={"verify_signature": False})


if __name__ == "__main__":
    os.system("echo starting")
    app.run(host="0.0.0.0", debug=True)
