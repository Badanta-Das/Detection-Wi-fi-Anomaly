"""
Flask Application Factory for Unified Wi-Fi Anomaly Detection System (Phase 5).
Configures application lifecycle, database connections, REST API blueprints,
and global security and error handling policies.
"""

import os
import logging
from typing import Optional, Dict, Any
from flask import Flask, jsonify, render_template, send_from_directory

from src.dashboard.database import DatabaseManager, DEFAULT_DB_PATH
from src.dashboard.state_manager import DashboardStateManager
from src.dashboard.api import api_bp
from src.config import config

logger = logging.getLogger(__name__)


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """
    Creates and configures a Flask application instance.
    """
    app = Flask(
        __name__,
        static_folder=os.path.abspath("src/dashboard/static"),
        template_folder=os.path.abspath("src/dashboard/templates")
    )

    # Default configuration
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "wifi-soc-dashboard-secret-key-2026"),
        MAX_CONTENT_LENGTH=config.api.max_content_length,
        DATABASE_PATH=str(config.database.db_path),
        UPLOAD_FOLDER=str(config.paths.uploads_dir)
    )

    if test_config:
        app.config.update(test_config)

    # Ensure required directories exist
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(app.config["DATABASE_PATH"])), exist_ok=True)

    # Initialize SQLite Database & State Manager
    db_mgr = DatabaseManager(db_path=app.config["DATABASE_PATH"])
    app.db_manager = db_mgr
    force_new = app.config.get("TESTING", False)
    state_mgr = DashboardStateManager.get_instance(db_manager=db_mgr, force_new=force_new)
    app.state_manager = state_mgr

    # Register API Blueprint
    app.register_blueprint(api_bp)

    # Root endpoint renders SOC Dashboard UI
    @app.route("/")
    def index():
        return render_template("dashboard.html")

    # Favicon endpoint
    @app.route("/favicon.ico")
    def favicon():
        return send_from_directory(
            app.static_folder,
            "favicon.ico",
            mimetype="image/vnd.microsoft.icon"
        )

    # API Info endpoint
    @app.route("/api/info")
    def api_info():
        return jsonify({
            "name": "Wi-Fi Network Anomaly Detection System",
            "version": "5.0-SOC",
            "status": "OPERATIONAL",
            "api_documentation": "/api/status"
        })

    # Global Error Handlers (Standardized JSON)
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({"success": False, "error": "Bad Request", "detail": str(error)}), 400

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({"success": False, "error": "Not Found", "detail": str(error)}), 404

    @app.errorhandler(413)
    def file_too_large(error):
        return jsonify({
            "success": False,
            "error": "File Too Large",
            "detail": "Uploaded file exceeds maximum allowed limit (100MB)."
        }), 413

    @app.errorhandler(500)
    def internal_error(error):
        logger.error(f"Internal Server Error: {error}")
        return jsonify({"success": False, "error": "Internal Server Error", "detail": str(error)}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
