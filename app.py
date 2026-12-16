# Secure Login System - Flask + SQLite + bcrypt + optional 2FA
# Run:  python app.py    then open http://127.0.0.1:5000
import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta

import bcrypt
import pyotp
from flask import Flask, request, session, redirect, abort, render_template_string
from werkzeug.exceptions import HTTPException

app = Flask(__name__)
# Secret comes from an environment variable; a random one is used if not set
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True    # JavaScript cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.permanent_session_lifetime = timedelta(minutes=15)

DATABASE = "users.db"
logging.basicConfig(filename="app.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")


# ---------- Rate limiting (stops password guessing) ----------
MAX_TRIES = 10            # form submits allowed per IP address...
WINDOW = 15 * 60          # ...in 15 minutes
attempts = {}             # IP address -> list of times


@app.before_request
def rate_limit():
    if request.method == "POST" and request.path in ("/login", "/register", "/verify", "/enable-2fa"):
        now = time.time()
        recent = [t for t in attempts.get(request.remote_addr, []) if now - t < WINDOW]
        if len(recent) >= MAX_TRIES:
            logging.warning("Rate limit hit: %s", request.remote_addr)
            abort(429, "Too many attempts. Try again after 15 minutes.")
        attempts[request.remote_addr] = recent + [now]


# ---------- Security headers ----------
@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:       # only when running on HTTPS
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


# ---------- Error handling (never show code details to the user) ----------
@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):     # normal 400, 404, 429 pages
        return error
    logging.exception("Server error")
    return "Something went wrong.", 500


# ---------- Database ----------
def run_query(sql, values=()):
    """Run one SQL command. The ? placeholders stop SQL injection."""
    connection = sqlite3.connect(DATABASE)
    try:
        row = connection.execute(sql, values).fetchone()
        connection.commit()
        return row
    finally:
        connection.close()      # always close, even if there is an error


def create_table():
    run_query("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash BLOB NOT NULL,
        totp_secret TEXT)""")


# ---------- Input validation ----------
def check_input(username, password):
    """Return an error message, or None if the input is fine."""
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        return "Username: 3-20 letters, numbers or _ only."
    if len(password) < 8 or len(password.encode()) > 72:   # bcrypt limit is 72 bytes
        return "Password must be 8 to 72 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return "Password needs at least one letter and one number."
    return None


# ---------- CSRF protection (stops other websites submitting our forms) ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        if not session.get("csrf") or request.form.get("csrf") != session["csrf"]:
            abort(400, "Form expired. Go back, refresh and try again.")


# ---------- Page design ----------
PAGE = """
<!doctype html>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<style>
  body { font-family: sans-serif; max-width: 340px; margin: 40px auto; padding: 0 16px; }
  input, button { width: 100%; padding: 8px; margin: 6px 0; box-sizing: border-box; }
  .msg { color: #b00020; }
</style>
<h2>{{ title }}</h2>
<p class="msg">{{ message }}</p>
"""

CSRF_FIELD = '<input type="hidden" name="csrf" value="{{ token }}">'

LOGIN_FIELDS = """
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
"""

CODE_FIELD = '<input name="code" placeholder="6-digit code" inputmode="numeric" required>'


def show(title, body, message="", **data):
    return render_template_string(PAGE + body, title=title, message=message,
                                  token=csrf_token(), **data)


def form(fields, button):
    return '<form method="post">' + CSRF_FIELD + fields + "<button>" + button + "</button></form>"


def log_user_in(username):
    session.clear()              # fresh session after login
    session.permanent = True     # expires after 15 minutes of no activity
    session["user"] = username


# ---------- Routes ----------
@app.route("/")
def home():
    return redirect("/dashboard" if "user" in session else "/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        message = check_input(username, password)
        if not message:
            password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
            try:
                run_query("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                          (username, password_hash))
                return redirect("/login")
            except sqlite3.IntegrityError:
                message = "Username already taken."
    body = form(LOGIN_FIELDS, "Register") + '<a href="/login">Already registered? Login</a>'
    return show("Register", body, message)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = run_query("SELECT password_hash, totp_secret FROM users WHERE username = ?",
                         (username,))
        if user and len(password.encode()) <= 72 and bcrypt.checkpw(password.encode(), user[0]):
            if user[1]:                          # 2FA is ON: ask for the code first
                session.clear()
                session["waiting_2fa"] = username
                session["tries"] = 0
                return redirect("/verify")
            log_user_in(username)
            return redirect("/dashboard")
        logging.warning("Failed login from %s", request.remote_addr)
        message = "Wrong username or password."   # do not reveal which one is wrong
    body = form(LOGIN_FIELDS, "Login") + '<a href="/register">New user? Register</a>'
    return show("Login", body, message)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    username = session.get("waiting_2fa")
    if not username:
        return redirect("/login")
    message = ""
    if request.method == "POST":
        secret = run_query("SELECT totp_secret FROM users WHERE username = ?", (username,))[0]
        if pyotp.TOTP(secret).verify(request.form.get("code", "")):
            log_user_in(username)
            return redirect("/dashboard")
        session["tries"] += 1
        if session["tries"] >= 5:
            session.clear()
            return redirect("/login")
        message = "Wrong code."
    return show("Enter 2FA code", form(CODE_FIELD, "Verify"), message)


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    user = run_query("SELECT totp_secret FROM users WHERE username = ?", (session["user"],))
    if not user:
        session.clear()
        return redirect("/login")
    body = "<p>Welcome, <b>{{ name }}</b>!</p>"
    if user[0]:
        body += "<p>2FA is ON.</p>"
    else:
        body += '<p><a href="/enable-2fa">Turn on 2FA</a></p>'
    body += '<form method="post" action="/logout">' + CSRF_FIELD + "<button>Logout</button></form>"
    return show("Dashboard", body, name=session["user"])


@app.route("/enable-2fa", methods=["GET", "POST"])
def enable_2fa():
    if "user" not in session:
        return redirect("/login")
    current = run_query("SELECT totp_secret FROM users WHERE username = ?", (session["user"],))
    if not current or current[0]:        # already ON
        return redirect("/dashboard")
    if "new_secret" not in session:
        session["new_secret"] = pyotp.random_base32()
    message = ""
    if request.method == "POST":
        if pyotp.TOTP(session["new_secret"]).verify(request.form.get("code", "")):
            run_query("UPDATE users SET totp_secret = ? WHERE username = ?",
                      (session.pop("new_secret"), session["user"]))
            return redirect("/dashboard")
        message = "Wrong code, try again."
    body = ("<p>In Google Authenticator choose <b>Enter a setup key</b> and type:</p>"
            "<p><code>{{ secret }}</code></p>") + form(CODE_FIELD, "Turn on 2FA")
    return show("Set up 2FA", body, message, secret=session["new_secret"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


create_table()

if __name__ == "__main__":
    app.run()     # keep debug OFF for security
