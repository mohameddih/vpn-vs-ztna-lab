"""SOC dashboard.

Reads the REAL audit streams written by the IdP, PDP and apps (JSON lines on a
shared volume) and renders live allow/deny decisions. Nothing here is
hard-coded: if no attacks have run, the tables are empty. This replaces the
earlier mock dashboard that displayed canned "SUCCESS/BLOCKED" strings.
"""
from __future__ import annotations

import glob
import json
import os

from flask import Flask, jsonify, render_template

app = Flask(__name__)
AUDIT_DIR = os.environ.get("AUDIT_DIR", "/audit")


def _read_stream(name: str, limit: int = 200) -> list[dict]:
    path = os.path.join(AUDIT_DIR, name)
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return out[-limit:]


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/api/events")
def events():
    decisions = _read_stream("pdp.log")
    allow = sum(1 for d in decisions if d.get("allow"))
    deny = sum(1 for d in decisions if d.get("allow") is False)
    return jsonify(
        decisions=decisions[-100:],
        tokens=_read_stream("idp.log")[-50:],
        legacy=_read_stream("legacy.log")[-50:],
        direct_blocks=[e for e in _read_stream("app.log")
                       if e.get("event") == "direct_access_blocked"][-50:],
        totals={"allow": allow, "deny": deny,
                "streams_present": [os.path.basename(p) for p in
                                    glob.glob(os.path.join(AUDIT_DIR, "*.log"))]},
    )


@app.get("/")
def index():
    return render_template("dashboard.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
