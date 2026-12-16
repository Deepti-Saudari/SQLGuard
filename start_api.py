"""Start the API on the host-provided port, including managed Docker hosts."""
from __future__ import annotations

import os
import subprocess
import sys


port = os.getenv("PORT", "8000")
raise SystemExit(subprocess.call([
    sys.executable, "-m", "uvicorn", "sqlguard.api:app",
    "--app-dir", "src", "--host", "0.0.0.0", "--port", port,
]))
