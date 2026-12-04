"""CyberFortress Security Lab entry point."""
import argparse
import os

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Start the loopback CyberFortress Security Lab.")
    parser.add_argument("--lab-mode", choices=("vulnerable", "corrected"))
    mode = parser.parse_args().lab_mode
    if mode:
        os.environ["LAB_MODE"] = mode

from cyberfortress_lab import create_lab, target

__all__ = ["target", "create_lab"]

if __name__ == "__main__":
    target.run(host="127.0.0.1", port=5001, debug=os.getenv("FLASK_DEBUG") == "1", use_reloader=False)
