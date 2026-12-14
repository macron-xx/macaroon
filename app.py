"""PDF Vault — Flask backend.

Stores uploaded documents on disk and metadata in SQLite.
Maintainer-only deletion is enforced server-side via a session cookie.
Uploads require a category — the server rejects requests without one.

Local run:
    export MAINTAINER_PASSWORD=petromacron
    export SECRET_KEY=dev-secret
    flask --app app run --debug
"""

import os
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    abort,
    jsonify,
    request,
    send_file,
    send_from_directory,
    session,
)
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(BASE_DIR, "uploads"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "vault.db"))

MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_REQUEST_SIZE = 55 * 1024 * 1024

ALLOWED_TYPES = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "md": "text/markdown",
    "rtf": "application/rtf",
    "odt": "application/vnd.oasis.opendocument.text",
}

CATEGORIES = {
    "ee":        "Electrical Engineering",
    "cs":        "Computer Science",
    "cyber":     "Cybersecurity",
    "coding":    "Coding & Programming",
    "math":      "Mathematics",
    "physics":   "Physics",
    "chem":      "Chemistry",
    "bio":       "Biology",
    "nursing":   "Nursing",
    "surgery":   "Surgery",
    "med":       "Medicine",
    "pharm":     "Pharmacy",
    "dent":      "Dentistry",
    "vet":       "Veterinary",
    "biz":       "Business",
    "econ":      "Economics",
    "law":       "Law",
    "edu":       "Education",
    "psych":     "Psychology",
    "eng":       "Engineering (General)",
    "mech":      "Mechanical Engineering",
    "civil":     "Civil Engineering",
    "arch":      "Architecture",
    "agri":      "Agriculture",
    "other":     "Other",
}

PASSWORD_HASH = os.environ.get("MAINTAINER_PASSWORD_HASH", "").strip()
PASSWORD_PLAIN = os.environ.get("MAINTAINER_PASSWORD", "").strip()

LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 10
_login_attempts = {}

app = Flask(__name__, static_folder=None)

_secret = os.environ.get("SECRET_KEY", "").strip()
if not _secret:
    _secret = os.urandom(32).hex()
    print("[warn] SECRET_KEY not set — using a random key; sessions reset on restart.")

app.config.update(
    SECRET_KEY=_secret,
    MAX_CONTENT_LENGTH=MAX_REQUEST_SIZE,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)


def get_db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    con = get_db()
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            id            TEXT PRIMARY KEY,
            original_name TEXT NOT NULL,
            stored_name   TEXT NOT NULL,
            ext           TEXT NOT NULL,
            size          INTEGER NOT NULL,
            category      TEXT NOT NULL DEFAULT 'other',
            uploaded_at   TEXT NOT NULL
        )
        """
    )
    cols = [r["name"] for r in con.execute("PRAGMA table_info(files)").fetchall()]
    if "category" not in cols:
        con.execute("ALTER TABLE files ADD COLUMN category TEXT NOT NULL DEFAULT 'other'")
    con.commit()
    con.close()


def file_record(row):
    return {
        "id": row["id"],
        "name": row["original_name"],
        "ext": row["ext"],
        "size": row["size"],
        "category": row["category"],
        "uploaded_at": row["uploaded_at"],
    }


def get_file_row(file_id):
    con = get_db()
    row = con.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    con.close()
    return row


def client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def too_many_attempts(ip):
    now = time.time()
    recent = [t for t in _login_attempts.get(ip, []) if now - t < LOGIN_WINDOW_SECONDS]
    _login_attempts[ip] = recent
    return len(recent) >= LOGIN_MAX_ATTEMPTS


def record_attempt(ip):
    _login_attempts.setdefault(ip, []).append(time.time())


def verify_password(password):
    if PASSWORD_HASH:
        try:
            return check_password_hash(PASSWORD_HASH, password)
        except ValueError:
            return False
    if PASSWORD_PLAIN:
        return password == PASSWORD_PLAIN
    return False


def require_maintainer():
    if not session.get("maintainer"):
        abort(403)


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/api/session")
def session_state():
    return jsonify(maintainer=bool(session.get("maintainer")))


@app.post("/api/login")
def login():
    ip = client_ip()
    if too_many_attempts(ip):
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429

    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password", ""))

    if verify_password(password):
        session["maintainer"] = True
        session.permanent = True
        _login_attempts.pop(ip, None)
        return jsonify(ok=True)

    record_attempt(ip)
    return jsonify(error="Incorrect password."), 401


@app.post("/api/logout")
def logout():
    session.pop("maintainer", None)
    return jsonify(ok=True)


@app.get("/api/categories")
def list_categories():
    return jsonify([{"key": k, "label": v} for k, v in CATEGORIES.items()])


@app.get("/api/files")
def list_files():
    category = (request.args.get("category") or "").strip().lower()
    con = get_db()
    if category and category in CATEGORIES:
        rows = con.execute(
            "SELECT * FROM files WHERE category = ? "
            "ORDER BY uploaded_at DESC, rowid DESC",
            (category,),
        ).fetchall()
    else:
        rows = con.execute(
            "SELECT * FROM files ORDER BY uploaded_at DESC, rowid DESC"
        ).fetchall()
    con.close()
    return jsonify([file_record(r) for r in rows])


@app.post("/api/upload")
def upload_files():
    incoming = request.files.getlist("files")
    if not incoming:
        return jsonify(error="No files provided."), 400

    # Category is REQUIRED — reject requests that don't supply a valid one.
    raw_category = (request.form.get("category") or "").strip().lower()
    if not raw_category:
        return jsonify(error="A field/category is required before uploading."), 400
    if raw_category not in CATEGORIES:
        return jsonify(error="Unknown category. Pick a valid field."), 400
    category = raw_category

    created = []
    skipped = []

    con = get_db()
    for f in incoming:
        if not f or not f.filename:
            continue

        original_name = os.path.basename(f.filename).strip()
        safe_name = secure_filename(original_name)
        ext = safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""

        if ext not in ALLOWED_TYPES:
            skipped.append({"name": original_name, "reason": "unsupported type"})
            continue

        file_id = uuid.uuid4().hex
        stored_name = f"{file_id}.{ext}"
        path = os.path.join(UPLOAD_DIR, stored_name)

        try:
            f.save(path)
        except OSError:
            skipped.append({"name": original_name, "reason": "could not save"})
            continue

        size = os.path.getsize(path)
        if size == 0:
            os.remove(path)
            skipped.append({"name": original_name, "reason": "empty file"})
            continue
        if size > MAX_FILE_SIZE:
            os.remove(path)
            skipped.append({"name": original_name, "reason": "too large"})
            continue

        uploaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        con.execute(
            "INSERT INTO files (id, original_name, stored_name, ext, size, category, uploaded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (file_id, original_name, stored_name, ext, size, category, uploaded_at),
        )
        created.append(
            {
                "id": file_id,
                "name": original_name,
                "ext": ext,
                "size": size,
                "category": category,
                "uploaded_at": uploaded_at,
            }
        )

    con.commit()
    con.close()
    return jsonify(files=created, skipped=skipped), 201


def _send_file_row(row, as_attachment):
    if row is None:
        abort(404)
    path = os.path.join(UPLOAD_DIR, row["stored_name"])
    if not os.path.isfile(path):
        abort(404)
    return send_file(
        path,
        mimetype=ALLOWED_TYPES.get(row["ext"], "application/octet-stream"),
        as_attachment=as_attachment,
        download_name=row["original_name"],
        conditional=True,
    )


@app.get("/api/files/<file_id>/raw")
def raw_file(file_id):
    return _send_file_row(get_file_row(file_id), as_attachment=False)


@app.get("/api/files/<file_id>/download")
def download_file(file_id):
    return _send_file_row(get_file_row(file_id), as_attachment=True)


@app.delete("/api/files/<file_id>")
def delete_file(file_id):
    require_maintainer()

    row = get_file_row(file_id)
    if row is None:
        return jsonify(error="Not found."), 404

    path = os.path.join(UPLOAD_DIR, row["stored_name"])
    if os.path.isfile(path):
        os.remove(path)

    con = get_db()
    con.execute("DELETE FROM files WHERE id = ?", (file_id,))
    con.commit()
    con.close()

    return jsonify(ok=True)


@app.errorhandler(403)
def forbidden(_):
    return jsonify(error="Forbidden."), 403


@app.errorhandler(404)
def not_found(_):
    return jsonify(error="Not found."), 404


@app.errorhandler(413)
def too_large(_):
    return jsonify(error="Upload too large. Max 50MB per file."), 413


init_db()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=True)