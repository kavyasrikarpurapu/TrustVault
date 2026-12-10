"""Flask application factory, server-side session verification, and error handlers."""

import sqlalchemy as sa
from flask import Flask, jsonify, session
from flask_wtf.csrf import CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix

from app.extensions import cors, csrf, db, login_manager, migrate
from app.models import User, UserSession
from app.routes.admin import admin_bp
from app.routes.audit import audit_bp
from app.routes.auth import auth_bp
from app.routes.documents import documents_bp
from app.routes.sharing import sharing_bp
from app.services.audit_service import record_audit_event
from app.utils.security import hash_session_token
from config import Config


def create_app(config_object=Config) -> Flask:
    """Create and configure the TrustVault Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_object)

    if app.config.get("FLASK_ENV") == "production":
        insecure_secret = "dev-only-insecure-key-change-in-production"
        if not app.config.get("SECRET_KEY") or app.config["SECRET_KEY"] == insecure_secret:
            raise RuntimeError("SECRET_KEY must be set to a strong secret in production.")
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db, directory=app.config.get("MIGRATIONS_DIR"))
    login_manager.init_app(app)
    csrf.init_app(app)
    allowed_origins = [
        origin.strip().rstrip("/")
        for origin in app.config["FRONTEND_URL"].split(",")
        if origin.strip()
    ]
    cors.init_app(
        app,
        resources={r"/api/*": {"origins": allowed_origins}},
        supports_credentials=True,
        allow_headers=["Content-Type", "X-CSRFToken", "X-CSRF-Token"],
        methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    )

    @login_manager.user_loader
    def load_user(user_id: str):
        """Load user ONLY if a valid, unrevoked, unexpired server-side session exists."""
        raw_token = session.get("sid")
        if not raw_token:
            return None

        token_hash = hash_session_token(raw_token)
        srv_session = UserSession.query.filter_by(token_hash=token_hash).first()
        if srv_session is None or not srv_session.is_valid():
            session.clear()
            return None

        if str(srv_session.user_id) != str(user_id):
            session.clear()
            return None

        user = db.session.get(User, srv_session.user_id)
        if user is None or not user.is_active:
            session.clear()
            return None

        return user

    @login_manager.unauthorized_handler
    def handle_unauthorized():
        """Return JSON 401 instead of HTML redirect for API routes."""
        return jsonify({"error": "Authentication required."}), 401

    @app.errorhandler(CSRFError)
    def handle_csrf_error(exc: CSRFError):
        """Record CSRF failure event and reject with 400."""
        try:
            record_audit_event(
                actor_id=None,
                action="CSRF_FAILED",
                status="FAILURE",
                details={"reason": exc.description},
                commit=True,
            )
        except Exception:
            db.session.rollback()
        return jsonify({"error": "CSRF token missing or invalid."}), 400

    @app.errorhandler(413)
    def handle_payload_too_large(_exc):
        return jsonify({"error": "Uploaded file exceeds maximum allowed size."}), 413

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(admin_bp)

    @app.route("/api/health", methods=["GET"])
    def health_check():
        """Database-backed readiness and health check."""
        try:
            db.session.execute(sa.text("SELECT 1"))
            return jsonify({"status": "ok", "database": "connected"}), 200
        except Exception:
            return jsonify({"status": "degraded", "database": "disconnected"}), 503

    return app
