"""
Flask web application and REST API entry point for NetScan - Network Port Scanner.
"""

from collections import defaultdict, deque
import threading
import time
from typing import Any, Deque, Dict, Optional

from flask import Flask, jsonify, render_template, request

from config import Config, PORT_REFERENCE_LIST
import database
from scanner import AuthorizationError, ScanManager, ValidationError


class SlidingWindowRateLimiter:
    """Thread-safe in-memory rate limiter for scan requests per client IP."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def is_allowed(self, client_key: str) -> bool:
        """Record a request timestamp and return False if rate limit is exceeded."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            timestamps = self._requests[client_key]
            while timestamps and timestamps[0] < cutoff:
                timestamps.popleft()

            if len(timestamps) >= self.max_requests:
                return False

            timestamps.append(now)
            return True


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config["APP_NAME"] = Config.APP_NAME
    app.config["DATABASE_PATH"] = Config.DATABASE_PATH
    app.config["RATE_LIMIT_MAX_SCANS"] = Config.RATE_LIMIT_MAX_SCANS
    app.config["RATE_LIMIT_WINDOW_SECONDS"] = Config.RATE_LIMIT_WINDOW_SECONDS

    if test_config:
        app.config.update(test_config)

    db_path = app.config["DATABASE_PATH"]
    database.init_db(db_path)

    scan_manager = ScanManager(db_path=db_path)
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=app.config["RATE_LIMIT_MAX_SCANS"],
        window_seconds=app.config["RATE_LIMIT_WINDOW_SECONDS"],
    )

    @app.after_request
    def apply_security_headers(response):
        """Attach defensive HTTP security headers to every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data:;"
        )
        return response

    # ------------------------------------------------------------------
    # Frontend Page Routes
    # ------------------------------------------------------------------

    @app.route("/")
    def dashboard_page():
        return render_template("dashboard.html", active_page="dashboard")

    @app.route("/scanner")
    def scanner_page():
        return render_template(
            "scanner.html",
            active_page="scanner",
            default_target=Config.DEFAULT_TARGET,
            default_timeout=Config.DEFAULT_TIMEOUT,
            max_custom_ports=Config.MAX_CUSTOM_SCAN_PORTS,
            quick_ports=Config.QUICK_SCAN_PORTS,
        )

    @app.route("/history")
    def history_page():
        return render_template("history.html", active_page="history")

    @app.route("/ports")
    def ports_page():
        return render_template("ports.html", active_page="ports")

    @app.route("/about")
    def about_page():
        return render_template(
            "about.html",
            active_page="about",
            authorized_targets=sorted(Config.AUTHORIZED_HOSTNAMES),
        )

    # ------------------------------------------------------------------
    # REST API Endpoints
    # ------------------------------------------------------------------

    @app.route("/api/scan", methods=["POST"])
    def api_start_scan():
        client_ip = request.remote_addr or "127.0.0.1"
        if not rate_limiter.is_allowed(client_ip):
            return (
                jsonify(
                    {
                        "error": (
                            "Rate limit exceeded. Please wait before starting another scan."
                        )
                    }
                ),
                429,
            )

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid or missing JSON request body."}), 400

        try:
            job = scan_manager.start_scan(
                target=payload.get("target", Config.DEFAULT_TARGET),
                scan_mode=payload.get("scan_mode", "quick"),
                start_port=payload.get("start_port"),
                end_port=payload.get("end_port"),
                timeout=payload.get("timeout", Config.DEFAULT_TIMEOUT),
            )
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        except AuthorizationError as exc:
            return jsonify({"error": str(exc)}), 403
        except Exception:
            return (
                jsonify({"error": "Unexpected error while initializing scan."}),
                500,
            )

        return (
            jsonify(
                {
                    "message": "Authorized scan started.",
                    "scan_id": job.scan_id,
                    "target_input": job.target_input,
                    "target_ip": job.resolved_ip,
                    "scan_type": job.scan_type,
                    "port_range": job.port_range,
                    "total_ports": job.total_ports,
                }
            ),
            202,
        )

    @app.route("/api/scan/status/<scan_id>", methods=["GET"])
    def api_scan_status(scan_id: str):
        status = scan_manager.get_status(scan_id)
        if status is None:
            return jsonify({"error": "Scan job not found."}), 404
        return jsonify(status), 200

    @app.route("/api/scan/cancel/<scan_id>", methods=["POST"])
    def api_cancel_scan(scan_id: str):
        found, message = scan_manager.cancel_scan(scan_id)
        if not found:
            return jsonify({"error": message}), 404
        if message.startswith("Scan already"):
            return jsonify({"message": message}), 409
        return jsonify({"message": message, "scan_id": scan_id}), 200

    @app.route("/api/history", methods=["GET"])
    def api_get_history():
        search_query = request.args.get("q", "").strip()
        records = database.get_scan_history(db_path, search_query=search_query)
        return jsonify({"scans": records, "count": len(records)}), 200

    @app.route("/api/history/<int:scan_id>", methods=["GET"])
    def api_get_history_detail(scan_id: int):
        record = database.get_scan_by_id(db_path, scan_id)
        if record is None:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(record), 200

    @app.route("/api/history/<int:scan_id>", methods=["DELETE"])
    def api_delete_history(scan_id: int):
        deleted = database.delete_scan(db_path, scan_id)
        if not deleted:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify({"message": f"Scan #{scan_id} deleted successfully."}), 200

    @app.route("/api/dashboard", methods=["GET"])
    def api_dashboard():
        stats = database.get_dashboard_stats(db_path)
        return jsonify(stats), 200

    @app.route("/api/ports", methods=["GET"])
    def api_ports():
        query = request.args.get("q", "").strip().lower()
        if query:
            filtered = [
                entry
                for entry in PORT_REFERENCE_LIST
                if query in entry["port"].lower()
                or query in entry["service"].lower()
                or query in entry["purpose"].lower()
                or query in entry["explanation"].lower()
                or query in entry["security_considerations"].lower()
            ]
        else:
            filtered = PORT_REFERENCE_LIST

        return jsonify({"ports": filtered, "count": len(filtered)}), 200

    # ------------------------------------------------------------------
    # JSON Error Handlers for API Routes
    # ------------------------------------------------------------------

    @app.errorhandler(404)
    def handle_not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Requested API endpoint was not found."}), 404
        return render_template("dashboard.html", active_page="dashboard"), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
        return "Method Not Allowed", 405

    @app.errorhandler(500)
    def handle_internal_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return "Internal Server Error", 500

    return app


if __name__ == "__main__":
    import socket

    # Warn cleanly if another local service is already bound to the target port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        if probe.connect_ex((Config.HOST, Config.PORT)) == 0:
            print(
                f"[WARNING] Port {Config.PORT} on {Config.HOST} is already in use by another process.\n"
                f"Stop the existing service on port {Config.PORT} or start NetScan on another port:\n"
                f"  $env:NETSCAN_PORT=5001; python app.py"
            )
            raise SystemExit(1)

    application = create_app()
    application.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
