"""Where the suite keeps its files (user database, keystores, known hosts)."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    """Data folder: $SCS_DATA_DIR if set, otherwise <project>/data."""
    path = Path(os.environ.get("SCS_DATA_DIR", PROJECT_ROOT / "data"))
    path.mkdir(parents=True, exist_ok=True)
    return path
