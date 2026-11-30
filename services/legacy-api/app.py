"""Legacy "castle-and-moat" application, reachable over the flat VPN LAN.

This represents the pre-Zero-Trust world the project critiques. It performs a
single authentication at login and then trusts anyone who can reach it on the
network. There is no per-request authorization, no device check, and the data
endpoint is wide open to any host on the corporate subnet — exactly the
conditions that let a compromised VPN client move laterally and read the data.

The weaknesses here are intentional and documented; this is the control group
the ZTNA side is measured against.
"""
from __future__ import annotations

import os
import sys

import pymysql
from flask import Flask, g, jsonify, request

sys.path.append("/app")
from common import json_log  # noqa: E402

app = Flask(__name__)
AUDIT = os.environ.get("AUDIT_LOG", "/audit/legacy.log")

DB = {
    "host": os.environ.get("DB_HOST", "db"),
    "user": os.environ.get("DB_USER", "app_ro"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "company"),
    "cursorclass": pymysql.cursors.DictCursor,
}


def db():
    if "db" not in g:
        g.db = pymysql.connect(**DB)
    return g.db


@app.teardown_appcontext
def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/api/records")
def records():
    # No authorization at all: being on the network is treated as trust.
    with db().cursor() as cur:
        cur.execute("SELECT id, customer, amount, created FROM records ORDER BY id")
        rows = cur.fetchall()
    for r in rows:
        r["amount"] = float(r["amount"])
        r["created"] = r["created"].isoformat()
    json_log(AUDIT, {"event": "data_read", "src": request.remote_addr,
                     "rows": len(rows), "note": "no per-request authz"})
    return jsonify(records=rows)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
