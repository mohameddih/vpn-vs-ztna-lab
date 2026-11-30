"""Protected application ("crown jewels").

This is a "dark" service: in docker-compose it publishes NO host ports and sits
on an internal-only network. The only way in is through the PEP, which has
already consulted the PDP. By the time a request arrives here, identity headers
(X-Ztna-User / X-Ztna-Role) have been set by the trusted PEP.

Defense in depth: the app still refuses requests that arrive without those
headers (so it is not naked if someone reaches it on the internal network), and
it reads the database with a least-privilege account — never MySQL root.
"""
from __future__ import annotations

import os
import sys

import pymysql
from flask import Flask, g, jsonify, request

sys.path.append("/app")
from common import json_log  # noqa: E402

app = Flask(__name__)
AUDIT = os.environ.get("AUDIT_LOG", "/audit/app.log")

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


@app.before_request
def _require_pep_identity():
    if request.path == "/healthz":
        return None
    # Identity is asserted only by the PEP after a PDP allow. If it is missing,
    # the request did not come through the enforcement path -> refuse.
    if not request.headers.get("X-Ztna-User"):
        json_log(AUDIT, {"event": "direct_access_blocked", "path": request.path})
        return jsonify(error="no verified identity; access only via PEP"), 403
    return None


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/api/records")
def records():
    user = request.headers.get("X-Ztna-User")
    role = request.headers.get("X-Ztna-Role")
    with db().cursor() as cur:
        cur.execute("SELECT id, customer, amount, created FROM records ORDER BY id")
        rows = cur.fetchall()
    for r in rows:
        r["amount"] = float(r["amount"])
        r["created"] = r["created"].isoformat()
    json_log(AUDIT, {"event": "data_read", "user": user, "role": role,
                     "rows": len(rows)})
    return jsonify(records=rows, served_to=user, role=role)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9200)
