"""Authentication, session management, CSRF, and user lookup endpoints."""

from datetime import timedelta

from flask import Blueprint, current_app, g, jsonify, request, session
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import User, UserSession, utc_now
from app.services.audit_service import record_audit_event
from app.utils.security import (
    check_and_record_auth_rate_limit,
    clear_auth_rate_limit,
    generate_session_token,
    get_client_ip,
    hash_session_token,
    normalize_email,
    validate_email_address,
    validate_password_strength,
    validate_username,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.route("/csrf-token", methods=["GET"])
def get_csrf_token():
    """Issue a fresh CSRF token bound to the current Flask session."""
    return jsonify({"csrf_token": generate_csrf()}), 200


@auth_bp.route("/register", methods=["POST"])
def register():
    """Register a new standard USER account with strict backend input validation."""
    ip = get_client_ip()
    allowed, retry_after = check_and_record_auth_rate_limit(f"register_ip:{ip}", record_attempt=True)
    if not allowed:
        db.session.commit()
        return (
            jsonify({"error": f"Too many registration attempts. Try again in {retry_after} seconds."}),
            429,
        )

    data = request.get_json(silent=True) or {}
    username_ok, username_or_err = validate_username(data.get("username", ""))
    if not username_ok:
        db.session.rollback()
        return jsonify({"error": username_or_err}), 400

    email_ok, email_or_err = validate_email_address(data.get("email", ""))
    if not email_ok:
        db.session.rollback()
        return jsonify({"error": email_or_err}), 400

    password = data.get("password", "")
    confirm_password = data.get("confirm_password")
    if confirm_password is not None and password != confirm_password:
        db.session.rollback()
        return jsonify({"error": "Password and confirm password do not match."}), 400

    pw_ok, pw_err = validate_password_strength(password)
    if not pw_ok:
        db.session.rollback()
        return jsonify({"error": pw_err}), 400

    if User.query.filter_by(email=email_or_err).first() is not None:
        db.session.rollback()
        return jsonify({"error": "An account with this email already exists."}), 409

    # Role is strictly hardcoded to USER regardless of client payload
    user = User(
        username=username_or_err,
        email=email_or_err,
        role="USER",
        is_active=True,
    )
    user.set_password(password)

    try:
        db.session.add(user)
        db.session.flush()
        record_audit_event(
            actor_id=user.id,
            action="USER_REGISTERED",
            status="SUCCESS",
            document_id=None,
            details={"ip": ip, "role": user.role},
            commit=False,
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "An account with this email already exists."}), 409

    return jsonify({"message": "Registration successful.", "user": user.to_public_dict()}), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    """Authenticate user, enforce brute-force limits, and issue server-side session."""
    data = request.get_json(silent=True) or {}
    raw_email = data.get("email", "")
    password = data.get("password", "")
    email = normalize_email(raw_email)
    ip = get_client_ip()

    if not email or not isinstance(password, str) or not password:
        return jsonify({"error": "Email and password are required."}), 400

    ip_scope = f"login_ip:{ip}"
    acct_scope = f"login_acct:{ip}:{email}"

    ip_allowed, ip_retry = check_and_record_auth_rate_limit(ip_scope, record_attempt=False)
    acct_allowed, acct_retry = check_and_record_auth_rate_limit(acct_scope, record_attempt=False)
    if not ip_allowed or not acct_allowed:
        retry_after = max(ip_retry, acct_retry)
        record_audit_event(
            actor_id=None,
            action="LOGIN_FAILED",
            status="FAILURE",
            details={"reason": "rate_limited", "email": email, "ip": ip},
            commit=True,
        )
        return (
            jsonify({"error": f"Too many failed login attempts. Try again in {retry_after} seconds."}),
            429,
        )

    user = User.query.filter_by(email=email).first()
    if user is None or not user.is_active or not user.verify_password(password):
        check_and_record_auth_rate_limit(ip_scope, record_attempt=True)
        check_and_record_auth_rate_limit(acct_scope, record_attempt=True)
        record_audit_event(
            actor_id=user.id if user else None,
            action="LOGIN_FAILED",
            status="FAILURE",
            details={"reason": "invalid_credentials", "email": email, "ip": ip},
            commit=False,
        )
        db.session.commit()
        return jsonify({"error": "Invalid email or password."}), 401

    # Clear brute-force tracking on valid authentication
    clear_auth_rate_limit(acct_scope)

    # Create server-side session record in PostgreSQL
    raw_token = generate_session_token()
    lifetime = current_app.config.get("PERMANENT_SESSION_LIFETIME", timedelta(minutes=60))
    now = utc_now()
    server_session = UserSession(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        ip_address=ip,
        user_agent=(request.user_agent.string or "")[:255],
        created_at=now,
        expires_at=now + lifetime,
    )
    db.session.add(server_session)
    db.session.flush()

    record_audit_event(
        actor_id=user.id,
        action="LOGIN",
        status="SUCCESS",
        details={"ip": ip, "session_id": str(server_session.id)},
        commit=False,
    )
    db.session.commit()

    # Rotate Flask session cookie, clear cached request CSRF token, and bind server session ID
    session.clear()
    g.pop("csrf_token", None)
    session["sid"] = raw_token
    session.permanent = True
    login_user(user, remember=False)

    return (
        jsonify(
            {
                "message": "Login successful.",
                "user": user.to_public_dict(),
                "csrf_token": generate_csrf(),
                "expires_at": server_session.expires_at.isoformat(),
            }
        ),
        200,
    )


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Revoke server-side session in PostgreSQL and clear session cookies."""
    raw_token = session.get("sid")
    ip = get_client_ip()
    if raw_token:
        srv_sess = UserSession.query.filter_by(token_hash=hash_session_token(raw_token)).first()
        if srv_sess and srv_sess.revoked_at is None:
            srv_sess.revoked_at = utc_now()
            db.session.flush()

    record_audit_event(
        actor_id=current_user.id,
        action="LOGOUT",
        status="SUCCESS",
        details={"ip": ip},
        commit=False,
    )
    db.session.commit()

    logout_user()
    session.clear()
    return jsonify({"message": "Logged out successfully."}), 200


@auth_bp.route("/me", methods=["GET"])
@login_required
def me():
    """Return currently authenticated user profile and fresh CSRF token."""
    raw_token = session.get("sid")
    expires_at = None
    if raw_token:
        srv_sess = UserSession.query.filter_by(token_hash=hash_session_token(raw_token)).first()
        if srv_sess:
            expires_at = srv_sess.expires_at.isoformat()

    return (
        jsonify(
            {
                "user": current_user.to_public_dict(),
                "csrf_token": generate_csrf(),
                "expires_at": expires_at,
            }
        ),
        200,
    )


@auth_bp.route("/users/search", methods=["GET"])
@login_required
def search_users():
    """Search registered active users by email for document sharing."""
    query_str = normalize_email(request.args.get("email", ""))
    if len(query_str) < 3:
        return jsonify({"users": []}), 200

    matches = (
        User.query.filter(
            User.is_active.is_(True),
            User.id != current_user.id,
            User.email.ilike(f"%{query_str}%"),
        )
        .order_by(User.email.asc())
        .limit(10)
        .all()
    )

    return (
        jsonify(
            {
                "users": [
                    {
                        "id": str(u.id),
                        "username": u.username,
                        "email": u.email,
                    }
                    for u in matches
                ]
            }
        ),
        200,
    )
