import secrets

from flask import Flask, jsonify, request, session
from flask_cors import CORS
from werkzeug.middleware.proxy_fix import ProxyFix

from api.routes import bp as routes_bp
from config import Config
from modules.database import ensure_totp_columns
from scheduler import start_scheduler
from socket_service import init_socketio, start_live_broadcast
from utils.logger import setup_logging


def create_app() -> Flask:
    ensure_totp_columns()
    app = Flask(
        __name__,
        template_folder="../frontend/templates",
        static_folder="../frontend/static",
        static_url_path="/static",
    )
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SECURE"] = Config.SESSION_COOKIE_SECURE
    app.config["SESSION_COOKIE_SAMESITE"] = Config.SESSION_COOKIE_SAMESITE
    app.config["PERMANENT_SESSION_LIFETIME"] = 1800
    # If app is behind reverse proxy (nginx/caddy), trust X-Forwarded-Proto/Host.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[assignment]
    CORS(app)
    init_socketio(app)
    if not app.config.get("_VPN_LIVE_BROADCAST_STARTED"):
        app.config["_VPN_LIVE_BROADCAST_STARTED"] = True
        start_live_broadcast(app)

    @app.before_request
    def ensure_csrf() -> tuple[dict, int] | None:
        token = session.get("csrf_token")
        if not token:
            session["csrf_token"] = secrets.token_hex(32)

        # CSRF: не трогаем login и Engine.IO (Socket.IO шлёт POST без заголовка X-CSRF-Token).
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return None
        if request.path == "/login" or request.path.startswith("/socket.io"):
            return None
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not sent or sent != session.get("csrf_token"):
            return jsonify({"success": False, "error": "CSRF token missing or invalid"}), 403
        return None

    @app.before_request
    def enforce_https_redirect() -> tuple[dict, int] | None:
        if not Config.FORCE_HTTPS:
            return None
        if request.is_secure:
            return None
        if request.headers.get("X-Forwarded-Proto", "").lower() == "https":
            return None
        url = request.url.replace("http://", "https://", 1)
        return jsonify({"success": False, "error": "Use HTTPS", "redirect_to": url}), 426

    @app.context_processor
    def inject_csrf_token() -> dict[str, str]:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_hex(32)
            session["csrf_token"] = token
        return {"csrf_token": token}

    @app.after_request
    def apply_security_headers(resp):
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
        # Harden browser behavior for admin panel pages.
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
            max_age = max(int(Config.HSTS_MAX_AGE), 0)
            resp.headers["Strict-Transport-Security"] = f"max-age={max_age}; includeSubDomains"
        return resp

    app.register_blueprint(routes_bp)
    return app


if __name__ == "__main__":
    logger = setup_logging()
    logger.info("Starting VPN Management System")
    app = create_app()
    start_scheduler()
    from socket_service import socketio

    socketio.run(app, host=Config.HOST, port=Config.PORT, debug=Config.DEBUG, allow_unsafe_werkzeug=True)
