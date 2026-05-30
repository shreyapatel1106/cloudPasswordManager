# =============================================================
#  CloudPasswordManager – app.py
#  Single-file Flask app: routes, models, encryption all here.
# =============================================================

import os
import base64
import hashlib
from datetime        import timedelta
from functools       import wraps

import bcrypt
import pymysql
import pymysql.cursors
from cryptography.fernet import Fernet
from dotenv              import load_dotenv
from flask               import (Flask, render_template, request, redirect,
                                  url_for, session, flash, jsonify)
from flask_wtf.csrf      import CSRFProtect

load_dotenv()

app = Flask(__name__)
app.secret_key                         = os.getenv("SECRET_KEY", "dev-secret")
app.config["WTF_CSRF_ENABLED"]         = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
    minutes=int(os.getenv("SESSION_TIMEOUT", 30))
)
app.config["SESSION_COOKIE_HTTPONLY"]  = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)


# =============================================================
#  DATABASE HELPERS
# =============================================================

def get_db():
    """Open and return a PyMySQL connection."""
    return pymysql.connect(
        host     = os.getenv("DB_HOST", "localhost"),
        user     = os.getenv("DB_USER", "root"),
        password = os.getenv("DB_PASSWORD", ""),
        database = os.getenv("DB_NAME", "cloud_pm"),
        charset  = "utf8mb4",
        cursorclass = pymysql.cursors.DictCursor,
    )


def db_one(sql, args=()):
    """Return a single row dict or None."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, args)
            return cur.fetchone()
    finally:
        conn.close()


def db_all(sql, args=()):
    """Return all rows as list of dicts."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, args)
            return cur.fetchall()
    finally:
        conn.close()


def db_run(sql, args=()):
    """Execute INSERT / UPDATE / DELETE. Return lastrowid."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, args)
            conn.commit()
            return cur.lastrowid
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# =============================================================
#  ENCRYPTION HELPERS
# =============================================================

def make_salt():
    """Generate a random base64-encoded 32-byte salt."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


def derive_key(salt_b64: str) -> bytes:
    """
    Derive a Fernet key by combining MASTER_KEY + per-user salt
    via PBKDF2-HMAC-SHA256 (100 000 iterations).
    """
    master = os.getenv("MASTER_KEY", "")
    if not master:
        raise RuntimeError("MASTER_KEY not set in .env!")
    salt = base64.urlsafe_b64decode(salt_b64.encode())
    dk   = hashlib.pbkdf2_hmac("sha256", master.encode(), salt, 100_000, 32)
    return base64.urlsafe_b64encode(dk)


def encrypt_pw(plain: str, salt: str) -> str:
    """Encrypt a plain-text password; return Fernet token string."""
    return Fernet(derive_key(salt)).encrypt(plain.encode()).decode()


def decrypt_pw(token: str, salt: str) -> str:
    """Decrypt a Fernet token back to plain text."""
    return Fernet(derive_key(salt)).decrypt(token.encode()).decode()


# =============================================================
#  AUTH HELPERS
# =============================================================

def hash_pw(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def check_pw(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def login_required(f):
    """Decorator: redirect to login if not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# =============================================================
#  BEFORE REQUEST – session timeout guard
# =============================================================

@app.before_request
def guard():
    """Auto-logout on expired session."""
    open_endpoints = {"login", "register", "static"}
    if request.endpoint in open_endpoints or request.endpoint is None:
        return
    if "user_id" not in session:
        flash("Session expired. Please log in again.", "warning")
        return redirect(url_for("login"))


# =============================================================
#  ROUTES – AUTH
# =============================================================

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        plain = request.form.get("password", "")

        # Basic input check
        if not email or not plain:
            error = "All fields are required."
        else:
            user = db_one("SELECT * FROM users WHERE email = %s", (email,))
            if user and check_pw(plain, user["password_hash"]):
                session.clear()
                session.permanent  = True
                session["user_id"]  = user["id"]
                session["username"] = user["username"]
                session["salt"]     = user["salt"]
                db_run("UPDATE users SET created_at = created_at WHERE id = %s", (user["id"],))
                flash(f"Welcome back, {user['username']}!", "success")
                return redirect(url_for("dashboard"))
            else:
                error = "Invalid email or password."

    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip().lower()
        plain    = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        # Validation
        if not all([username, email, plain, confirm]):
            error = "All fields are required."
        elif len(username) < 3:
            error = "Username must be at least 3 characters."
        elif len(plain) < 8:
            error = "Password must be at least 8 characters."
        elif plain != confirm:
            error = "Passwords do not match."
        else:
            try:
                salt = make_salt()
                db_run(
                    "INSERT INTO users (username, email, password_hash, salt) VALUES (%s,%s,%s,%s)",
                    (username, email, hash_pw(plain), salt)
                )
                flash("Account created! Please log in.", "success")
                return redirect(url_for("login"))
            except pymysql.err.IntegrityError:
                error = "Username or email already exists."

    return render_template("register.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# =============================================================
#  ROUTES – DASHBOARD
# =============================================================

@app.route("/dashboard")
@login_required
def dashboard():
    entries = db_all(
        "SELECT * FROM passwords WHERE user_id = %s ORDER BY website",
        (session["user_id"],)
    )
    return render_template("dashboard.html", entries=entries, count=len(entries))


# =============================================================
#  ROUTES – VAULT (Add / Edit / Delete / Search)
# =============================================================

@app.route("/add", methods=["GET", "POST"])
@login_required
def add_password():
    error = None
    if request.method == "POST":
        website  = request.form.get("website", "").strip()
        uname    = request.form.get("site_username", "").strip()
        plain    = request.form.get("password", "")
        notes    = request.form.get("notes", "").strip()

        if not all([website, uname, plain]):
            error = "Website, username and password are required."
        else:
            encrypted = encrypt_pw(plain, session["salt"])
            db_run(
                """INSERT INTO passwords
                   (user_id, website, site_username, encrypted_password, notes)
                   VALUES (%s,%s,%s,%s,%s)""",
                (session["user_id"], website, uname, encrypted, notes)
            )
            flash("Password saved securely!", "success")
            return redirect(url_for("dashboard"))

    return render_template("add_password.html", error=error, mode="add", entry=None)


@app.route("/edit/<int:entry_id>", methods=["GET", "POST"])
@login_required
def edit_password(entry_id):
    entry = db_one(
        "SELECT * FROM passwords WHERE id = %s AND user_id = %s",
        (entry_id, session["user_id"])
    )
    if not entry:
        flash("Entry not found.", "danger")
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        website = request.form.get("website", "").strip()
        uname   = request.form.get("site_username", "").strip()
        plain   = request.form.get("password", "")
        notes   = request.form.get("notes", "").strip()

        if not all([website, uname, plain]):
            error = "Website, username and password are required."
        else:
            encrypted = encrypt_pw(plain, session["salt"])
            db_run(
                """UPDATE passwords
                   SET website=%s, site_username=%s, encrypted_password=%s, notes=%s
                   WHERE id=%s AND user_id=%s""",
                (website, uname, encrypted, notes, entry_id, session["user_id"])
            )
            flash("Entry updated.", "success")
            return redirect(url_for("dashboard"))

    # Pre-fill form: decrypt existing password for editing
    prefill = dict(entry)
    prefill["plain_password"] = decrypt_pw(entry["encrypted_password"], session["salt"])
    return render_template("add_password.html", error=error, mode="edit",
                           entry=prefill, entry_id=entry_id)


@app.route("/delete/<int:entry_id>", methods=["POST"])
@login_required
def delete_password(entry_id):
    db_run(
        "DELETE FROM passwords WHERE id = %s AND user_id = %s",
        (entry_id, session["user_id"])
    )
    flash("Entry deleted.", "info")
    return redirect(url_for("dashboard"))


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    entries = db_all(
        "SELECT * FROM passwords WHERE user_id=%s AND website LIKE %s ORDER BY website",
        (session["user_id"], f"%{q}%")
    )
    return render_template("dashboard.html", entries=entries,
                           count=len(entries), search=q)


# =============================================================
#  REST API – decrypt single entry (for show/hide toggle)
# =============================================================

@app.route("/api/decrypt/<int:entry_id>")
@login_required
def api_decrypt(entry_id):
    entry = db_one(
        "SELECT encrypted_password FROM passwords WHERE id=%s AND user_id=%s",
        (entry_id, session["user_id"])
    )
    if not entry:
        return jsonify({"error": "Not found"}), 404
    try:
        plain = decrypt_pw(entry["encrypted_password"], session["salt"])
        return jsonify({"password": plain})
    except Exception:
        return jsonify({"error": "Decryption failed"}), 500


# =============================================================
#  RUN
# =============================================================

if __name__ == "__main__":
    app.run(debug=True, port=5000)
