"""CyberFortress application entry point."""
import os

from cyberfortress_app import app, create_app

__all__ = ["app", "create_app"]

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.getenv("FLASK_DEBUG") == "1", use_reloader=False)
