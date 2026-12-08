"""
Main Flask application for the File Encryption and Decryption Tool.

Provides:
- User registration, login, logout, and per-user session isolation
- Dashboard with encryption/decryption statistics and recent activity
- Authenticated AES-256-GCM file encryption and decryption endpoints
- Authorized file downloads with strict path-traversal protection
- Filterable operation history and per-user theme/output settings
"""

import hmac
import os
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from functools import wraps
from threading import Lock
from typing import Optional

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from config import Config
from database.models import (
    ApplicationSetting,
    FileOperation,
    PasswordVaultEntry,
    User,
    db,
)
from encryption import (
    AuthenticationError,
    DecryptionError,
    EncryptionError,
    InvalidFileFormatError,
    QR_STYLES,
    decrypt_file,
    decrypt_vault_payload,
    encrypt_file,
    encrypt_vault_payload,
    generate_custom_password,
    generate_passphrase,
    generate_rsa_keypair,
    generate_strong_password,
    inspect_encrypted_header,
    inspect_henc_header,
    render_creative_qr_data_uri,
    rsa_hybrid_decrypt_file,
    rsa_hybrid_encrypt_file,
)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def create_app(config_class=Config) -> Flask:
    """Application factory creating and configuring the Flask app."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Trust X-Forwarded-For / X-Forwarded-Proto behind Render, Railway, or Fly.io
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # Thread-safe sliding-window rate limiter store (bucket -> timestamps)
    rate_lock = Lock()
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    # Ensure runtime directories exist
    for folder in (
        app.config["INSTANCE_DIR"],
        app.config["UPLOAD_FOLDER"],
        app.config["ENCRYPTED_FOLDER"],
        app.config["DECRYPTED_FOLDER"],
    ):
        os.makedirs(folder, exist_ok=True)

    db.init_app(app)
    with app.app_context():
        try:
            db.create_all()
        except OperationalError as exc:
            # Guard against concurrent worker startup racing on SQLite table creation
            if "already exists" not in str(exc).lower():
                raise

    # ------------------------------------------------------------------
    # CSRF protection, rate limiting, and HTTP security headers
    # ------------------------------------------------------------------

    def get_csrf_token() -> str:
        """Return or initialize the per-session synchronizer CSRF token."""
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_hex(32)
            session["_csrf_token"] = token
        return token

    @app.context_processor
    def inject_security_helpers():
        return {"csrf_token": get_csrf_token}

    @app.before_request
    def enforce_csrf_protection() -> None:
        """Validate CSRF token on all state-changing HTTP methods."""
        if not app.config.get("CSRF_ENABLED", True):
            return
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return
        expected = session.get("_csrf_token")
        provided = (
            request.form.get("csrf_token")
            or request.headers.get("X-CSRF-Token")
            or ""
        )
        if not expected or not provided or not hmac.compare_digest(expected, provided):
            if request.path.startswith("/api/"):
                abort(403, description="Invalid or missing CSRF token.")
            flash("Your session expired or the security token was invalid. Please try again.", "danger")
            abort(403)

    def _rate_limit(scope: str, max_requests: int = 10, window_seconds: int = 300) -> bool:
        """Return True if the current client IP exceeded `max_requests` in `window_seconds`."""
        if not app.config.get("RATE_LIMIT_ENABLED", True):
            return False
        client_ip = request.remote_addr or "unknown"
        key = f"{scope}:{client_ip}"
        now = time.monotonic()
        cutoff = now - window_seconds
        with rate_lock:
            q = rate_buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                return True
            q.append(now)
            return False

    @app.after_request
    def apply_security_headers(response):
        """Attach OWASP-recommended HTTP security headers to every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if request.path.startswith(
            ("/passwords", "/api/passwords", "/encrypt", "/decrypt", "/download", "/rsa", "/api/rsa", "/api/qr")
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
        return response

    # ------------------------------------------------------------------
    # Request context & authentication helpers
    # ------------------------------------------------------------------

    @app.before_request
    def load_logged_in_user() -> None:
        """Load the authenticated user and their theme preference into `g`."""
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
            g.theme = session.get("guest_theme", "Dark")
        else:
            user = db.session.get(User, user_id)
            if user is None:
                session.clear()
                g.user = None
                g.theme = "Dark"
            else:
                g.user = user
                setting = ApplicationSetting.query.filter_by(user_id=user.id).first()
                g.theme = setting.theme if setting else "Dark"

    def login_required(view):
        """Decorator ensuring only authenticated users can access a route."""
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if g.user is None:
                flash("Please sign in to access your encryption workspace.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapped_view

    def _allowed_extension(filename: str, allowed_set: set[str]) -> bool:
        """Check whether a filename has an allowed extension."""
        if "." not in filename:
            return False
        ext = filename.rsplit(".", 1)[1].lower()
        return ext in allowed_set

    def _safe_filename(raw_name: str) -> str:
        """Sanitize an uploaded filename to prevent path injection."""
        cleaned = secure_filename(raw_name or "")
        return cleaned

    def _safe_remove(path: Optional[str]) -> None:
        """Silently remove a temporary file if it exists."""
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass

    def _verify_within_directory(base_dir: str, filename: str) -> str:
        """
        Verify that `base_dir/filename` resolves strictly inside `base_dir`,
        preventing directory traversal attacks.
        """
        base_abs = os.path.abspath(base_dir)
        target_abs = os.path.abspath(os.path.join(base_abs, filename))
        if os.path.commonpath([base_abs, target_abs]) != base_abs:
            abort(403)
        return target_abs

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err):
        max_mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        flash(f"File exceeds the maximum allowed size of {max_mb} MB.", "danger")
        return redirect(request.referrer or url_for("index")), 413

    @app.errorhandler(403)
    def handle_forbidden(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": getattr(err, "description", "Forbidden")}), 403
        return render_template(
            "error.html",
            error_code=403,
            error_title="Access Denied",
            error_message="Your security token expired or you do not have permission to access this resource.",
        ), 403

    @app.errorhandler(404)
    def handle_not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return render_template(
            "error.html",
            error_code=404,
            error_title="Page Not Found",
            error_message="The page or resource you requested does not exist.",
        ), 404

    @app.errorhandler(500)
    def handle_internal_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template(
            "error.html",
            error_code=500,
            error_title="Something Went Wrong",
            error_message="An unexpected error occurred while processing your request. Please try again.",
        ), 500

    # ------------------------------------------------------------------
    # Authentication routes
    # ------------------------------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register():
        """Register a new user account."""
        if g.user is not None:
            return redirect(url_for("index"))

        if request.method == "POST":
            if _rate_limit("register", max_requests=10, window_seconds=300):
                flash("Too many registration attempts. Please wait a few minutes.", "danger")
                return render_template("register.html"), 429

            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if len(username) < 3 or len(username) > 100:
                flash("Username must be between 3 and 100 characters.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 400

            if not EMAIL_REGEX.match(email):
                flash("Please enter a valid email address.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 400

            if len(password) < 8:
                flash("Account password must be at least 8 characters long.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 400

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 400

            if User.query.filter_by(username=username).first():
                flash("That username is already registered.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 409

            if User.query.filter_by(email=email).first():
                flash("That email address is already registered.", "danger")
                return render_template("register.html", form_username=username, form_email=email), 409

            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.flush()

            # Initialize default per-user settings (inherit guest theme preference)
            initial_theme = session.get("guest_theme", "Dark")
            if initial_theme not in ("Dark", "Light"):
                initial_theme = "Dark"
            setting = ApplicationSetting(
                user_id=user.id,
                default_output_path="encrypted_files",
                theme=initial_theme,
            )
            db.session.add(setting)
            db.session.commit()

            session.clear()
            session["user_id"] = user.id
            flash(f"Welcome, {user.username}. Your vault is ready.", "success")
            return redirect(url_for("index"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """Authenticate an existing user by username or email."""
        if g.user is not None:
            return redirect(url_for("index"))

        if request.method == "POST":
            if _rate_limit("login", max_requests=10, window_seconds=300):
                flash("Too many sign-in attempts. Please wait a few minutes.", "danger")
                return render_template("login.html"), 429

            identifier = (request.form.get("identifier") or "").strip()
            password = request.form.get("password") or ""

            if not identifier or not password:
                flash("Enter both your username/email and password.", "danger")
                return render_template("login.html"), 400

            user = User.query.filter(
                (User.username == identifier) | (User.email == identifier.lower())
            ).first()

            if user is None or not user.check_password(password):
                flash("Invalid credentials. Check your username/email and password.", "danger")
                return render_template("login.html"), 401

            session.clear()
            session["user_id"] = user.id
            flash(f"Signed in as {user.username}.", "success")

            next_url = request.args.get("next")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("index"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        """End the current user session."""
        session.clear()
        flash("You have been signed out.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Core application routes
    # ------------------------------------------------------------------

    @app.route("/")
    @login_required
    def index():
        """Display the main security dashboard with stats and recent activity."""
        user_ops = FileOperation.query.filter_by(user_id=g.user.id)

        total_encrypted = user_ops.filter_by(
            operation_type="Encrypt", operation_status="Success"
        ).count()
        total_decrypted = user_ops.filter_by(
            operation_type="Decrypt", operation_status="Success"
        ).count()
        total_failed = user_ops.filter_by(operation_status="Failed").count()
        total_ops = total_encrypted + total_decrypted + total_failed

        total_bytes = (
            db.session.query(db.func.coalesce(db.func.sum(FileOperation.file_size), 0))
            .filter_by(user_id=g.user.id, operation_status="Success")
            .scalar()
        )

        recent_activities = (
            FileOperation.query.filter_by(user_id=g.user.id)
            .order_by(FileOperation.created_at.desc())
            .limit(8)
            .all()
        )

        return render_template(
            "index.html",
            total_encrypted=total_encrypted,
            total_decrypted=total_decrypted,
            total_failed=total_failed,
            total_ops=total_ops,
            total_bytes=total_bytes,
            recent_activities=recent_activities,
        )

    @app.route("/encrypt", methods=["GET", "POST"])
    @login_required
    def encrypt_route():
        """Display the encryption form and process file encryption requests."""
        result_operation = None

        if request.method == "POST":
            if _rate_limit("decrypt", max_requests=20, window_seconds=300):
                flash("Too many decryption attempts. Please wait a few minutes.", "danger")
                return render_template("decrypt.html"), 429

            uploaded = request.files.get("file")
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if uploaded is None or not uploaded.filename:
                flash("Select a file to encrypt.", "danger")
                return render_template("encrypt.html"), 400

            original_name = _safe_filename(uploaded.filename)
            if not original_name:
                flash("Invalid filename. Rename the file and try again.", "danger")
                return render_template("encrypt.html"), 400

            if not _allowed_extension(
                original_name, app.config["ALLOWED_ENCRYPT_EXTENSIONS"]
            ):
                flash(
                    f"Unsupported file type for '{original_name}'. "
                    "Upload a document, image, archive, or text file.",
                    "danger",
                )
                return render_template("encrypt.html"), 400

            if not password.strip():
                flash("Enter an encryption password.", "danger")
                return render_template("encrypt.html"), 400

            if confirm_password and password != confirm_password:
                flash("Encryption passwords do not match.", "danger")
                return render_template("encrypt.html"), 400

            unique_prefix = uuid.uuid4().hex[:12]
            temp_upload_path = os.path.join(
                app.config["UPLOAD_FOLDER"], f"{unique_prefix}_{original_name}"
            )
            display_enc_name = f"{original_name}.enc"
            stored_enc_name = f"{unique_prefix}_{display_enc_name}"
            output_enc_path = os.path.join(
                app.config["ENCRYPTED_FOLDER"], stored_enc_name
            )

            try:
                uploaded.save(temp_upload_path)
                meta = encrypt_file(
                    input_path=temp_upload_path,
                    output_path=output_enc_path,
                    password=password,
                    original_filename=original_name,
                )

                op = FileOperation(
                    user_id=g.user.id,
                    original_filename=original_name,
                    encrypted_filename=display_enc_name,
                    stored_filename=stored_enc_name,
                    operation_type="Encrypt",
                    algorithm=meta["algorithm"],
                    file_size=meta["plaintext_size"],
                    operation_status="Success",
                )
                db.session.add(op)
                db.session.commit()
                result_operation = op
                flash(
                    f"Encrypted '{original_name}' with AES-256-GCM. Ready to download.",
                    "success",
                )
            except EncryptionError as exc:
                _safe_remove(output_enc_path)
                op = FileOperation(
                    user_id=g.user.id,
                    original_filename=original_name,
                    encrypted_filename=display_enc_name,
                    stored_filename=None,
                    operation_type="Encrypt",
                    algorithm="AES-256-GCM",
                    file_size=0,
                    operation_status="Failed",
                )
                db.session.add(op)
                db.session.commit()
                flash(str(exc), "danger")
                return render_template("encrypt.html"), 400
            finally:
                # Always delete raw plaintext upload from temporary staging
                _safe_remove(temp_upload_path)

        return render_template("encrypt.html", result_operation=result_operation)

    @app.route("/decrypt", methods=["GET", "POST"])
    @login_required
    def decrypt_route():
        """Display the decryption form and process `.enc` decryption requests."""
        result_operation = None

        if request.method == "POST":
            if _rate_limit("decrypt", max_requests=20, window_seconds=300):
                flash("Too many decryption attempts. Please wait a few minutes.", "danger")
                return render_template("decrypt.html"), 429

            uploaded = request.files.get("file")
            password = request.form.get("password") or ""

            if uploaded is None or not uploaded.filename:
                flash("Select an encrypted (.enc) file to decrypt.", "danger")
                return render_template("decrypt.html"), 400

            enc_name = _safe_filename(uploaded.filename)
            if not enc_name or not _allowed_extension(
                enc_name, app.config["ALLOWED_DECRYPT_EXTENSIONS"]
            ):
                flash(
                    "Unsupported file format. Only '.enc' files created by this tool can be decrypted.",
                    "danger",
                )
                return render_template("decrypt.html"), 400

            if not password.strip():
                flash("Enter the decryption password.", "danger")
                return render_template("decrypt.html"), 400

            unique_prefix = uuid.uuid4().hex[:12]
            temp_upload_path = os.path.join(
                app.config["UPLOAD_FOLDER"], f"{unique_prefix}_{enc_name}"
            )

            fallback_original = enc_name[:-4] if enc_name.lower().endswith(".enc") else enc_name
            original_name = fallback_original
            output_dec_path = None

            try:
                uploaded.save(temp_upload_path)

                # Read embedded original filename from the authenticated header
                header_meta = inspect_encrypted_header(temp_upload_path)
                original_name = _safe_filename(header_meta["original_filename"]) or fallback_original

                stored_dec_name = f"{unique_prefix}_{original_name}"
                output_dec_path = os.path.join(
                    app.config["DECRYPTED_FOLDER"], stored_dec_name
                )

                meta = decrypt_file(
                    input_path=temp_upload_path,
                    output_path=output_dec_path,
                    password=password,
                )

                op = FileOperation(
                    user_id=g.user.id,
                    original_filename=original_name,
                    encrypted_filename=enc_name,
                    stored_filename=stored_dec_name,
                    operation_type="Decrypt",
                    algorithm=meta["algorithm"],
                    file_size=meta["plaintext_size"],
                    operation_status="Success",
                )
                db.session.add(op)
                db.session.commit()
                result_operation = op
                flash(
                    f"Authenticated and restored '{original_name}'. Ready to download.",
                    "success",
                )
            except (AuthenticationError, InvalidFileFormatError, DecryptionError) as exc:
                _safe_remove(output_dec_path)
                op = FileOperation(
                    user_id=g.user.id,
                    original_filename=original_name,
                    encrypted_filename=enc_name,
                    stored_filename=None,
                    operation_type="Decrypt",
                    algorithm="AES-256-GCM",
                    file_size=0,
                    operation_status="Failed",
                )
                db.session.add(op)
                db.session.commit()
                flash(str(exc), "danger")
                return render_template("decrypt.html"), 400
            finally:
                _safe_remove(temp_upload_path)

        return render_template("decrypt.html", result_operation=result_operation)

    @app.route("/history")
    @login_required
    def history():
        """Display filterable encryption and decryption activity history."""
        op_type = request.args.get("type", "All")
        status = request.args.get("status", "All")
        query_text = (request.args.get("q") or "").strip()

        q = FileOperation.query.filter_by(user_id=g.user.id)

        if op_type in ("Encrypt", "Decrypt"):
            q = q.filter_by(operation_type=op_type)
        if status in ("Success", "Failed"):
            q = q.filter_by(operation_status=status)
        if query_text:
            like = f"%{query_text}%"
            q = q.filter(
                (FileOperation.original_filename.ilike(like))
                | (FileOperation.encrypted_filename.ilike(like))
            )

        operations = q.order_by(FileOperation.created_at.desc()).all()
        return render_template(
            "history.html",
            operations=operations,
            selected_type=op_type,
            selected_status=status,
            search_query=query_text,
        )

    @app.route("/download/<int:op_id>")
    @login_required
    def download_file(op_id: int):
        """Download an authorized encrypted or decrypted output file."""
        op = db.session.get(FileOperation, op_id)
        if op is None:
            abort(404)

        # Enforce strict per-user authorization
        if op.user_id != g.user.id:
            abort(403)

        if op.operation_status != "Success" or not op.stored_filename:
            flash("No output file is available for this operation.", "warning")
            return redirect(url_for("history"))

        if op.operation_type == "Encrypt":
            folder = app.config["ENCRYPTED_FOLDER"]
            download_name = op.encrypted_filename
        else:
            folder = app.config["DECRYPTED_FOLDER"]
            download_name = op.original_filename

        target_path = _verify_within_directory(folder, op.stored_filename)
        if not os.path.isfile(target_path):
            flash("The requested file is no longer stored on disk.", "warning")
            return redirect(url_for("history"))

        return send_from_directory(
            folder,
            op.stored_filename,
            as_attachment=True,
            download_name=download_name,
        )

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        """Manage per-user application settings (theme & default output folder)."""
        setting = ApplicationSetting.query.filter_by(user_id=g.user.id).first()
        if setting is None:
            setting = ApplicationSetting(
                user_id=g.user.id,
                default_output_path="encrypted_files",
                theme="Dark",
            )
            db.session.add(setting)
            db.session.commit()

        if request.method == "POST":
            theme = request.form.get("theme", "Dark")
            default_output_path = (
                request.form.get("default_output_path") or "encrypted_files"
            ).strip()

            if theme not in ("Dark", "Light"):
                theme = "Dark"

            # Restrict default_output_path to safe relative folder names
            if not re.match(r"^[a-zA-Z0-9_\-/]{1,120}$", default_output_path) or ".." in default_output_path:
                flash("Enter a valid relative folder name (letters, numbers, _, -, /).", "danger")
                return render_template("settings.html", setting=setting), 400

            setting.theme = theme
            setting.default_output_path = default_output_path
            db.session.commit()
            g.theme = theme
            flash("Settings saved.", "success")
            return redirect(url_for("settings"))

        return render_template("settings.html", setting=setting)

    # ------------------------------------------------------------------
    # JSON utility endpoints
    # ------------------------------------------------------------------

    @app.route("/api/generate-password", methods=["GET"])
    @login_required
    def api_generate_password():
        """Return a freshly generated cryptographically strong password."""
        length = request.args.get("length", default=20, type=int)
        return jsonify({"password": generate_strong_password(length=length)})

    @app.route("/api/theme", methods=["POST"])
    def api_toggle_theme():
        """Toggle between Dark and Light theme and persist in SQLite if signed in."""
        payload = request.get_json(silent=True) or {}
        requested = payload.get("theme")
        new_theme = "Light" if requested == "Light" else "Dark"

        if g.user is not None:
            setting = ApplicationSetting.query.filter_by(user_id=g.user.id).first()
            if setting is None:
                setting = ApplicationSetting(user_id=g.user.id, theme=new_theme)
                db.session.add(setting)
            else:
                setting.theme = new_theme
            db.session.commit()
        else:
            session["guest_theme"] = new_theme

        return jsonify({"theme": new_theme})

    # ------------------------------------------------------------------
    # Password Generator & Zero-Knowledge Password Vault routes
    # ------------------------------------------------------------------

    @app.route("/passwords", methods=["GET"])
    @login_required
    def passwords():
        """Display the customizable Password Generator and encrypted Vault."""
        entries = (
            PasswordVaultEntry.query.filter_by(user_id=g.user.id)
            .order_by(PasswordVaultEntry.created_at.desc())
            .all()
        )
        return render_template("passwords.html", entries=entries)

    @app.route("/api/passwords/generate", methods=["POST"])
    @login_required
    def api_passwords_generate():
        """Generate a customizable random password or Diceware-style passphrase."""
        payload = request.get_json(silent=True) or {}
        mode = payload.get("mode", "random")

        try:
            if mode == "passphrase":
                word_count = max(3, min(12, int(payload.get("word_count", 5))))
                result = generate_passphrase(
                    word_count=word_count,
                    separator=str(payload.get("separator", "-"))[:4],
                    capitalize=bool(payload.get("capitalize", True)),
                    include_number=bool(payload.get("include_number", True)),
                )
            else:
                length = max(8, min(64, int(payload.get("length", 20))))
                result = generate_custom_password(
                    length=length,
                    use_upper=bool(payload.get("use_upper", True)),
                    use_lower=bool(payload.get("use_lower", True)),
                    use_digits=bool(payload.get("use_digits", True)),
                    use_symbols=bool(payload.get("use_symbols", True)),
                    exclude_ambiguous=bool(payload.get("exclude_ambiguous", False)),
                )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": f"Invalid generator parameter: {exc}"}), 400
        return jsonify(result)

    @app.route("/passwords/save", methods=["POST"])
    @login_required
    def save_vault_entry():
        """Encrypt and save a new password entry using the Master Vault Passphrase."""
        label = (request.form.get("label") or "").strip()
        username_hint = (request.form.get("username_hint") or "").strip()
        category = (request.form.get("category") or "File Key").strip()
        secret_password = request.form.get("secret_password") or ""
        notes = (request.form.get("notes") or "").strip()
        master_passphrase = request.form.get("master_passphrase") or ""

        if not label or len(label) > 120:
            flash("Enter a label (1–120 characters) for this vault entry.", "danger")
            return redirect(url_for("passwords"))

        if category not in ("File Key", "Document", "Account", "Other"):
            category = "File Key"

        try:
            aad_context = f"vault:{g.user.id}:{label}"
            encrypted = encrypt_vault_payload(
                secret_password=secret_password,
                notes=notes,
                master_passphrase=master_passphrase,
                aad_context=aad_context,
            )
            entry = PasswordVaultEntry(
                user_id=g.user.id,
                label=label,
                username_hint=username_hint[:150] if username_hint else None,
                category=category,
                salt_b64=encrypted["salt_b64"],
                nonce_b64=encrypted["nonce_b64"],
                ciphertext_b64=encrypted["ciphertext_b64"],
                iterations=encrypted["iterations"],
            )
            db.session.add(entry)
            db.session.commit()
            flash(
                f"Encrypted and saved '{label}' to your Password Vault.",
                "success",
            )
        except EncryptionError as exc:
            flash(str(exc), "danger")

        return redirect(url_for("passwords"))

    @app.route("/api/passwords/<int:entry_id>/unlock", methods=["POST"])
    @login_required
    def api_unlock_vault_entry(entry_id: int):
        """Decrypt a vault entry in memory using the Master Vault Passphrase."""
        if _rate_limit("vault_unlock", max_requests=10, window_seconds=300):
            return jsonify({"error": "Too many unlock attempts. Please wait a few minutes."}), 429

        entry = db.session.get(PasswordVaultEntry, entry_id)
        if entry is None:
            return jsonify({"error": "Vault entry not found."}), 404
        if entry.user_id != g.user.id:
            return jsonify({"error": "Access denied."}), 403

        payload = request.get_json(silent=True) or {}
        master_passphrase = payload.get("master_passphrase") or ""

        try:
            aad_context = f"vault:{g.user.id}:{entry.label}"
            decrypted = decrypt_vault_payload(
                ciphertext_b64=entry.ciphertext_b64,
                salt_b64=entry.salt_b64,
                nonce_b64=entry.nonce_b64,
                master_passphrase=master_passphrase,
                aad_context=aad_context,
                iterations=entry.iterations,
            )
            return jsonify(decrypted)
        except (AuthenticationError, EncryptionError) as exc:
            return jsonify({"error": str(exc)}), 401

    @app.route("/passwords/<int:entry_id>/delete", methods=["POST"])
    @login_required
    def delete_vault_entry(entry_id: int):
        """Delete an owned vault entry."""
        entry = db.session.get(PasswordVaultEntry, entry_id)
        if entry is None:
            abort(404)
        if entry.user_id != g.user.id:
            abort(403)

        label = entry.label
        db.session.delete(entry)
        db.session.commit()
        flash(f"Removed '{label}' from your Password Vault.", "info")
        return redirect(url_for("passwords"))

    @app.route("/health", methods=["GET"])
    def health_check():
        """Lightweight health check endpoint for Docker / Render deployments."""
        return jsonify({"status": "ok"}), 200

    # ------------------------------------------------------------------
    # RSA-2048 + AES-256-GCM Hybrid Encryption routes
    # ------------------------------------------------------------------

    @app.route("/rsa", methods=["GET"])
    @login_required
    def rsa_workspace():
        """Display the RSA-2048 Hybrid Encryption & Keypair workspace."""
        return render_template("rsa.html", result_operation=None)

    @app.route("/api/rsa/generate-keys", methods=["POST"])
    @login_required
    def api_rsa_generate_keys():
        """Generate a fresh RSA-2048 keypair in memory (never stored on server)."""
        payload = request.get_json(silent=True) or {}
        passphrase = payload.get("passphrase") or None
        keys = generate_rsa_keypair(passphrase=passphrase)
        return jsonify(keys)

    @app.route("/rsa/encrypt", methods=["POST"])
    @login_required
    def rsa_encrypt_route():
        """Encrypt a file for a recipient's RSA Public Key (.henc)."""
        uploaded = request.files.get("file")
        public_pem = (request.form.get("public_pem") or "").strip()

        if uploaded is None or not uploaded.filename:
            flash("Select a file to encrypt with RSA Hybrid.", "danger")
            return render_template("rsa.html", result_operation=None), 400

        original_name = _safe_filename(uploaded.filename)
        if not original_name or not _allowed_extension(
            original_name, app.config["ALLOWED_ENCRYPT_EXTENSIONS"]
        ):
            flash("Unsupported file type for RSA hybrid encryption.", "danger")
            return render_template("rsa.html", result_operation=None), 400

        unique_prefix = uuid.uuid4().hex[:12]
        temp_upload_path = os.path.join(
            app.config["UPLOAD_FOLDER"], f"{unique_prefix}_{original_name}"
        )
        display_enc_name = f"{original_name}.henc"
        stored_enc_name = f"{unique_prefix}_{display_enc_name}"
        output_enc_path = os.path.join(
            app.config["ENCRYPTED_FOLDER"], stored_enc_name
        )

        try:
            uploaded.save(temp_upload_path)
            meta = rsa_hybrid_encrypt_file(
                input_path=temp_upload_path,
                output_path=output_enc_path,
                public_pem=public_pem,
                original_filename=original_name,
            )
            op = FileOperation(
                user_id=g.user.id,
                original_filename=original_name,
                encrypted_filename=display_enc_name,
                stored_filename=stored_enc_name,
                operation_type="Encrypt",
                algorithm=meta["algorithm"],
                file_size=meta["plaintext_size"],
                operation_status="Success",
            )
            db.session.add(op)
            db.session.commit()
            flash(
                f"Hybrid-encrypted '{original_name}' with RSA-2048 + AES-256-GCM.",
                "success",
            )
            return render_template("rsa.html", result_operation=op)
        except EncryptionError as exc:
            _safe_remove(output_enc_path)
            op = FileOperation(
                user_id=g.user.id,
                original_filename=original_name,
                encrypted_filename=display_enc_name,
                stored_filename=None,
                operation_type="Encrypt",
                algorithm="RSA-2048 + AES-256-GCM",
                file_size=0,
                operation_status="Failed",
            )
            db.session.add(op)
            db.session.commit()
            flash(str(exc), "danger")
            return render_template("rsa.html", result_operation=None), 400
        finally:
            _safe_remove(temp_upload_path)

    @app.route("/rsa/decrypt", methods=["POST"])
    @login_required
    def rsa_decrypt_route():
        """Decrypt a `.henc` file using the recipient's RSA Private Key."""
        if _rate_limit("decrypt", max_requests=20, window_seconds=300):
            flash("Too many decryption attempts. Please wait a few minutes.", "danger")
            return render_template("rsa.html", result_operation=None), 429

        uploaded = request.files.get("file")
        private_pem = (request.form.get("private_pem") or "").strip()
        passphrase = request.form.get("passphrase") or None

        if uploaded is None or not uploaded.filename:
            flash("Select a .henc file to decrypt.", "danger")
            return render_template("rsa.html", result_operation=None), 400

        enc_name = _safe_filename(uploaded.filename)
        if not enc_name or not enc_name.lower().endswith(".henc"):
            flash("Only '.henc' files created with RSA Hybrid Encryption are supported.", "danger")
            return render_template("rsa.html", result_operation=None), 400

        unique_prefix = uuid.uuid4().hex[:12]
        temp_upload_path = os.path.join(
            app.config["UPLOAD_FOLDER"], f"{unique_prefix}_{enc_name}"
        )
        fallback_original = enc_name[:-5]
        original_name = fallback_original
        output_dec_path = None

        try:
            uploaded.save(temp_upload_path)
            header_meta = inspect_henc_header(temp_upload_path)
            original_name = _safe_filename(header_meta["original_filename"]) or fallback_original

            stored_dec_name = f"{unique_prefix}_{original_name}"
            output_dec_path = os.path.join(
                app.config["DECRYPTED_FOLDER"], stored_dec_name
            )
            meta = rsa_hybrid_decrypt_file(
                input_path=temp_upload_path,
                output_path=output_dec_path,
                private_pem=private_pem,
                passphrase=passphrase,
            )
            op = FileOperation(
                user_id=g.user.id,
                original_filename=original_name,
                encrypted_filename=enc_name,
                stored_filename=stored_dec_name,
                operation_type="Decrypt",
                algorithm=meta["algorithm"],
                file_size=meta["plaintext_size"],
                operation_status="Success",
            )
            db.session.add(op)
            db.session.commit()
            flash(
                f"RSA unwrapped and authenticated '{original_name}'. Ready to download.",
                "success",
            )
            return render_template("rsa.html", result_operation=op)
        except (AuthenticationError, InvalidFileFormatError, DecryptionError) as exc:
            _safe_remove(output_dec_path)
            op = FileOperation(
                user_id=g.user.id,
                original_filename=original_name,
                encrypted_filename=enc_name,
                stored_filename=None,
                operation_type="Decrypt",
                algorithm="RSA-2048 + AES-256-GCM",
                file_size=0,
                operation_status="Failed",
            )
            db.session.add(op)
            db.session.commit()
            flash(str(exc), "danger")
            return render_template("rsa.html", result_operation=None), 400
        finally:
            _safe_remove(temp_upload_path)

    # ------------------------------------------------------------------
    # Creative Branded CipherQR Key Sharing endpoint
    # ------------------------------------------------------------------

    @app.route("/api/qr/render", methods=["POST"])
    @login_required
    def api_render_qr():
        """Render a custom branded CipherQR PNG locally as a data URI."""
        payload = request.get_json(silent=True) or {}
        data = (payload.get("data") or "").strip()
        style = payload.get("style", "remix")
        caption = (payload.get("caption") or "").strip()

        if style != "remix" and style not in QR_STYLES:
            style = "remix"

        try:
            rendered = render_creative_qr_data_uri(
                data=data,
                style_key=style,
                caption=caption,
            )
            return jsonify(
                {
                    "data_uri": rendered["data_uri"],
                    "style": style,
                    "style_name": rendered["style_name"],
                    "caption": rendered["caption"],
                }
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
