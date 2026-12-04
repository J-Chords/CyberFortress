"""Shared local configuration and workspace identity."""

import hashlib
import os
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RUNTIME_DIR = BASE_DIR / "runtime"
ENV_FILE = BASE_DIR / ".env"


def load_env(path: Path = ENV_FILE) -> None:
    """Read UTF-8 KEY=VALUE entries. Existing process values take precedence."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        key, separator, value = line.strip().partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key.strip(), value)


def configured(value: str | None) -> bool:
    return bool(value and value.strip() and not value.lower().startswith("replace-with-"))


def workspace_id() -> str:
    return hashlib.sha256(os.path.normcase(str(BASE_DIR)).encode("utf-8")).hexdigest()
