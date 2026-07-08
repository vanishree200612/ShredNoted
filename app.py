import base64
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text
from werkzeug.utils import secure_filename

from config.settings import BASE_DIR, DATABASE_URL, FLASK_DEBUG, MAX_CONTENT_LENGTH, SECRET_KEY, UPLOAD_DIR
from crypto_utils import decrypt_secret, encrypt_secret

INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_PATH = Path(UPLOAD_DIR)
DB_PATH = Path(DATABASE_URL.replace("sqlite://", "").replace("/", "", 1)) if DATABASE_URL.startswith("sqlite") else None

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("shrednoted")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


app = Flask(__name__, template_folder="templates")
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SQLALCHEMY_DATABASE_URI=DATABASE_URL,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    UPLOAD_FOLDER=str(UPLOAD_PATH),
    MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH,
)

UPLOAD_PATH.mkdir(parents=True, exist_ok=True)
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

db = SQLAlchemy(app)


def _delete_secret_file(secret):
    if secret.stored_path and os.path.exists(secret.stored_path):
        try:
            os.remove(secret.stored_path)
        except OSError as exc:
            logger.warning("Could not remove upload file %s: %s", secret.stored_path, exc)


def cleanup_expired():
    now = utc_now()
    expired = Secret.query.filter(Secret.expires_at < now).all()
    for secret in expired:
        _delete_secret_file(secret)
        db.session.delete(secret)
    db.session.commit()


class Secret(db.Model):
    __tablename__ = "secrets"

    id = db.Column(db.String(8), primary_key=True)
    ciphertext = db.Column(db.Text, nullable=False)
    views_left = db.Column(db.Integer, default=1, nullable=False)
    has_password = db.Column(db.Boolean, default=False, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    filename = db.Column(db.String(255), nullable=True)
    content_type = db.Column(db.String(255), nullable=True)
    stored_path = db.Column(db.String(500), nullable=True)
    is_file = db.Column(db.Boolean, default=False, nullable=False)

    def is_expired(self):
        return bool(self.expires_at and self.expires_at < utc_now())

    def is_burned(self):
        return self.views_left <= 0


def init_database():
    with app.app_context():
        db.create_all()
        inspector = inspect(db.engine)
        columns = {column["name"] for column in inspector.get_columns("secrets")}
        migrations = {
            "filename": "ALTER TABLE secrets ADD COLUMN filename VARCHAR(255)",
            "content_type": "ALTER TABLE secrets ADD COLUMN content_type VARCHAR(255)",
            "stored_path": "ALTER TABLE secrets ADD COLUMN stored_path VARCHAR(500)",
            "is_file": "ALTER TABLE secrets ADD COLUMN is_file BOOLEAN DEFAULT 0",
        }
        for column_name, statement in migrations.items():
            if column_name not in columns:
                db.session.execute(text(statement))
        db.session.commit()
        cleanup_expired()


init_database()


@app.before_request
def before_request():
    cleanup_expired()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/health")
def health_check():
    return jsonify({"status": "ok"})


@app.route("/create", methods=["POST"])
def create_secret():
    try:
        plaintext = request.form.get("text", "").strip()
        password = request.form.get("password", "")
        views = int(request.form.get("views", 1))
        expiry_hours = request.form.get("expiry", "never")
        uploaded_file = request.files.get("file")
    except ValueError as exc:
        logger.warning("Invalid form input: %s", exc)
        return jsonify({"error": "Invalid input"}), 400

    if not plaintext and not uploaded_file:
        return jsonify({"error": "Secret cannot be empty"}), 400

    if views < 1:
        views = 1

    secret_id = uuid.uuid4().hex[:8]
    expires_at = None
    if expiry_hours != "never":
        try:
            hours = int(expiry_hours)
        except ValueError:
            hours = 24
        expires_at = utc_now() + timedelta(hours=hours)

    try:
        payload = plaintext
        filename = None
        content_type = None
        stored_path = None
        is_file = False

        if uploaded_file and uploaded_file.filename:
            file_bytes = uploaded_file.read()
            if not file_bytes:
                return jsonify({"error": "Uploaded file is empty"}), 400

            filename = secure_filename(uploaded_file.filename)
            content_type = uploaded_file.content_type or "application/octet-stream"
            is_file = True
            payload = base64.b64encode(file_bytes).decode("utf-8")
            stored_path = str(UPLOAD_DIR / f"{secret_id}_{filename}")
            with open(stored_path, "wb") as handle:
                handle.write(encrypt_secret(payload, password).encode("utf-8"))

        ciphertext = encrypt_secret(payload, password)
        secret = Secret(
            id=secret_id,
            ciphertext=ciphertext,
            views_left=views,
            has_password=bool(password),
            expires_at=expires_at,
            filename=filename,
            content_type=content_type,
            stored_path=stored_path,
            is_file=is_file,
        )
        db.session.add(secret)
        db.session.commit()
    except Exception as exc:  # pragma: no cover - defensive guard
        db.session.rollback()
        logger.exception("Failed to create secret: %s", exc)
        return jsonify({"error": "Failed to create secret"}), 500

    link = request.host_url + "s/" + secret_id
    return jsonify(
        {
            "success": True,
            "link": link,
            "id": secret_id,
            "views": views,
            "expires": expiry_hours if expiry_hours != "never" else "Never",
            "is_file": is_file,
            "filename": filename,
        }
    )


@app.route("/s/<secret_id>")
def view_secret_page(secret_id):
    secret = Secret.query.get(secret_id)

    if not secret or secret.is_expired() or secret.is_burned():
        if secret:
            _delete_secret_file(secret)
            db.session.delete(secret)
            db.session.commit()
        return render_template("burned.html", message="This secret no longer exists."), 404

    return render_template(
        "view.html",
        secret_id=secret_id,
        has_password=secret.has_password,
        is_file=secret.is_file,
        filename=secret.filename,
    )


@app.route("/s/<secret_id>/decrypt", methods=["POST"])
def decrypt_secret_route(secret_id):
    secret = Secret.query.get(secret_id)

    if not secret:
        return jsonify({"error": "Secret not found"}), 404

    if secret.is_expired():
        _delete_secret_file(secret)
        db.session.delete(secret)
        db.session.commit()
        return jsonify({"error": "Secret has expired"}), 410

    if secret.is_burned():
        _delete_secret_file(secret)
        db.session.delete(secret)
        db.session.commit()
        return jsonify({"error": "Secret has already been destroyed"}), 410

    password = request.form.get("password", "")

    try:
        decrypted_payload = decrypt_secret(secret.ciphertext, password)
    except ValueError:
        return jsonify({"error": "Incorrect password"}), 401

    secret.views_left -= 1
    burned = secret.views_left <= 0

    if secret.is_file:
        text_value = f"File ready to download: {secret.filename or 'uploaded file'}"
        response = {
            "success": True,
            "text": text_value,
            "burned": burned,
            "views_left": secret.views_left if not burned else 0,
            "is_file": True,
            "filename": secret.filename,
            "download_url": f"/s/{secret_id}/download",
        }
    else:
        response = {
            "success": True,
            "text": decrypted_payload,
            "burned": burned,
            "views_left": secret.views_left if not burned else 0,
            "is_file": False,
        }

    if burned:
        _delete_secret_file(secret)
        db.session.delete(secret)
        db.session.commit()
    else:
        db.session.commit()

    return jsonify(response)


@app.route("/s/<secret_id>/download")
def download_secret(secret_id):
    secret = Secret.query.get(secret_id)
    if not secret:
        return jsonify({"error": "Secret not found"}), 404

    if secret.is_expired():
        _delete_secret_file(secret)
        db.session.delete(secret)
        db.session.commit()
        return jsonify({"error": "Secret has expired"}), 410

    if secret.is_burned():
        _delete_secret_file(secret)
        db.session.delete(secret)
        db.session.commit()
        return jsonify({"error": "Secret has already been destroyed"}), 410

    password = request.args.get("password", "") or request.form.get("password", "")

    try:
        decrypted_payload = decrypt_secret(secret.ciphertext, password)
    except ValueError:
        return jsonify({"error": "Incorrect password"}), 401

    if not secret.is_file:
        return jsonify({"error": "This secret is not a file"}), 400

    try:
        file_bytes = base64.b64decode(decrypted_payload.encode("utf-8"))
    except Exception as exc:
        logger.exception("Failed to decode downloaded file: %s", exc)
        return jsonify({"error": "Failed to read file"}), 500

    return send_file(
        BytesIO(file_bytes),
        download_name=secret.filename or "download.bin",
        mimetype=secret.content_type or "application/octet-stream",
        as_attachment=True,
    )


@app.errorhandler(404)
def not_found(error):
    return render_template("burned.html", message="This secret does not exist."), 404


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Unhandled server error: %s", error)
    return render_template("burned.html", message="Something went wrong on our end."), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes"}
    app.run(host="0.0.0.0", port=port, debug=debug_mode)