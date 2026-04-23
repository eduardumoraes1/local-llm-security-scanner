# ============================================================
# WARNING: This file is INTENTIONALLY VULNERABLE.
# It is part of the local-ai-security-scanner sample repo and
# exists solely to demonstrate what the scanner can detect.
# DO NOT use any of this code in production.
# ============================================================

import sqlite3
import subprocess
from flask import Flask, request, jsonify, session

app = Flask(__name__)

# VULNERABILITY 1: Hardcoded secret key — any attacker who reads this file
# can forge session cookies.
app.secret_key = "DEMO_SECRET_KEY_PLACEHOLDER"

# VULNERABILITY 2: Debug mode enabled in production — exposes an interactive
# debugger (with RCE potential) on unhandled exceptions.
app.debug = True

# VULNERABILITY 3: Hardcoded database credentials — credentials are committed
# to version control and visible to anyone with repo access.
DB_HOST     = "db.internal.company.com"
DB_USER     = "admin"
DB_PASSWORD = "DEMO_DB_PASSWORD_PLACEHOLDER"
DB_NAME     = "users_production"

# VULNERABILITY 4: AWS keys hardcoded in source — full programmatic access
# to production AWS account exposed in plaintext.
AWS_ACCESS_KEY_ID     = "DEMO_AWS_ACCESS_KEY_PLACEHOLDER"
AWS_SECRET_ACCESS_KEY = "DEMO_AWS_SECRET_PLACEHOLDER"
AWS_REGION            = "us-east-1"


def get_db():
    """Return a connection to the local SQLite database (for demo purposes)."""
    conn = sqlite3.connect("app.db")
    return conn


# VULNERABILITY 5: SQL Injection — user-supplied input is concatenated directly
# into the SQL string. An attacker can pass:
#   username = "' OR '1'='1"
# to bypass authentication entirely.
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = get_db()
    cursor = conn.cursor()

    # BAD — never concatenate user input into SQL
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        session["user"] = username
        return jsonify({"status": "ok", "message": "Logged in as " + username})
    return jsonify({"status": "error", "message": "Invalid credentials"}), 401


# VULNERABILITY 6: Command Injection — the `host` parameter is passed directly
# to the shell via `shell=True`. An attacker can supply:
#   host = "8.8.8.8; rm -rf /"
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # BAD — never pass user input to shell=True
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


# VULNERABILITY 7: Insecure Direct Object Reference (IDOR) — no ownership or
# authorisation check. Any authenticated user can read any other user's data
# by iterating user IDs.
@app.route("/user/<int:user_id>")
def get_user(user_id):
    # Missing check: is the logged-in user allowed to view this user_id?
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id={user_id}")   # also SQLi
    user = cursor.fetchone()
    conn.close()
    return jsonify({"user": user})


# VULNERABILITY 8: Broken function-level authorisation — the admin endpoint
# checks a URL parameter instead of a server-side session attribute. Any user
# can pass ?admin=true in the query string.
@app.route("/admin/delete-user", methods=["POST"])
def admin_delete_user():
    is_admin = request.args.get("admin", "false")   # client-controlled!
    if is_admin != "true":
        return jsonify({"error": "Forbidden"}), 403

    user_id = request.form.get("user_id")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(f"DELETE FROM users WHERE id={user_id}")   # also SQLi
    conn.commit()
    conn.close()
    return jsonify({"status": "user deleted"})


# VULNERABILITY 9: Open redirect — the `next` parameter is used without
# validation, allowing phishing attacks:
#   /redirect?next=https://evil.com
@app.route("/redirect")
def redirect_user():
    from flask import redirect
    next_url = request.args.get("next", "/")
    return redirect(next_url)   # no allow-list check


# VULNERABILITY 10: Sensitive data in logs — passwords and tokens are written
# to the application log, which may be stored insecurely.
@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username")
    password = request.form.get("password")
    app.logger.info(f"New registration: user={username} pass={password}")   # BAD
    # ... registration logic omitted ...
    return jsonify({"status": "registered"})


if __name__ == "__main__":
    # VULNERABILITY 11: Listening on 0.0.0.0 with debug=True exposes the
    # Werkzeug debugger (which includes a Python shell) to the network.
    app.run(host="0.0.0.0", port=5000, debug=True)
