"""Test package. Tests never touch the project's own files: shared.key lives in a
temporary folder for the whole test run (the first test that needs it creates it)."""

import tempfile
from pathlib import Path

from common import config

config.SHARED_KEY_FILE = Path(tempfile.mkdtemp(prefix="mmt-tests-")) / "shared.key"
