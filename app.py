"""Local admin authentication with persistent SQLite storage."""

from datetime import timedelta
from functools import wraps
from pathlib import Path
import os
import secrets
import sqlite3
import time
import sys
import webbrowser

from werkzeug.serving import make_server
from workspace import install_workspace

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent


def create_app(data_dir=None):
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    storage = Path(data_dir) if data_dir else ROOT / "data"
    storage.mkdir(parents=True, exist_ok=True)
    secret_path = storage / "session.key"
    try:
        with secret_path.open("xb") as secret_file:
            secret_file.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    app.config.update(
        SECRET_KEY=secret_path.read_bytes(),
        DATABASE=str(storage / "app.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=16384,
    )

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
        return g.db

    @app.teardown_appcontext
    def close_db(error=None):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    with app.app_context():
        db().executescript((ROOT / "schema.sql").read_text(encoding="utf-8-sig"))
        db().commit()

    def has_admin():
        return db().execute("SELECT 1 FROM admins LIMIT 1").fetchone() is not None

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf():
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            if not token or not secrets.compare_digest(token.encode("utf-8"), session.get("csrf", "").encode("utf-8")):
                abort(400, "Your form expired. Reload the page and try again.")

    @app.after_request
    def response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        return response

    def current_admin():
        if session.get("admin_id"):
            return db().execute("SELECT id,email,created_at,last_login_at,'admin' role FROM admins WHERE id=?", (session["admin_id"],)).fetchone()
        return db().execute("SELECT id,email,created_at,NULL last_login_at,'user' role FROM users WHERE id=?", (session.get("user_id"),)).fetchone()

    def require_login(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if current_admin() is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if has_admin():
            return redirect(url_for("login"))
        email = ""
        error = None
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(email) > 254 or email.count("@") != 1 or not all(email.split("@")) or any(c.isspace() for c in email):
                error = "Enter a valid email address."
            elif not 12 <= len(password) <= 128:
                error = "Choose a password between 12 and 128 characters."
            elif password != request.form.get("confirm_password"):
                error = "The passwords do not match. Try again."
            else:
                password_hash = generate_password_hash(password, method="scrypt:131072:8:1")
                connection = db()
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    if has_admin():
                        return redirect(url_for("login"))
                    connection.execute("INSERT INTO admins(email,password_hash) VALUES (?,?)", (email, password_hash))
                flash("Admin account created. Sign in with your email and password.")
                return redirect(url_for("login"))
        return render_template("auth.html", setup=True, email=email, error=error)

    # A fixed dummy hash keeps unknown-email verification on the same hashing path.
    dummy_hash = generate_password_hash(secrets.token_urlsafe(32), method="scrypt:131072:8:1")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not has_admin():
            return redirect(url_for("setup"))
        if current_admin() is not None:
            return redirect(url_for("home"))
        email = ""
        error = None
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            address = request.remote_addr or "local"
            cutoff = int(time.time()) - 300
            with db():
                db().execute("DELETE FROM login_attempts WHERE happened < ?", (cutoff,))
            attempts = db().execute("SELECT COUNT(*) FROM login_attempts WHERE address=?", (address,)).fetchone()[0]
            if attempts >= 5:
                return render_template("auth.html", setup=False, email=email, error="Too many attempts. Try again in five minutes."), 429
            admin = db().execute("SELECT id,password_hash,'admin' role FROM admins WHERE email=?", (email,)).fetchone()
            if admin is None:
                admin = db().execute("SELECT id,password_hash,'user' role FROM users WHERE email=?", (email,)).fetchone()
            valid = check_password_hash(admin["password_hash"] if admin else dummy_hash, password)
            if admin and valid:
                with db():
                    db().execute("DELETE FROM login_attempts WHERE address=?", (address,))
                    if admin["role"]=="admin":
                        db().execute("UPDATE admins SET last_login_at=CURRENT_TIMESTAMP WHERE id=?", (admin["id"],))
                session.clear()
                session["admin_id" if admin["role"]=="admin" else "user_id"] = admin["id"]
                session.permanent = True
                return redirect(url_for("home"))
            with db():
                db().execute("INSERT INTO login_attempts(address,happened) VALUES (?,?)", (address, int(time.time())))
            error = "Email or password is incorrect. Try again."
        return render_template("auth.html", setup=False, email=email, error=error)

    @app.get("/")
    @require_login
    def home():
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    install_workspace(app, db, current_admin, require_login)
    return app


if __name__ == "__main__":
    application = create_app()
    server = make_server("127.0.0.1", int(os.environ.get("PORT", "0")), application, threaded=True)
    address = f"http://127.0.0.1:{server.server_port}"
    (ROOT / "data" / "server-url.txt").write_text(address, encoding="utf-8")
    print(f"Server ready. Open {address}", flush=True)
    if "--open-browser" in sys.argv:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Server stopped.", flush=True)
    finally:
        server.server_close()
