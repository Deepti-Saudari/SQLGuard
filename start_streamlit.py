"""Load a runtime-mounted Streamlit secrets file and start the UI server."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


source = Path(os.getenv("SQLGUARD_STREAMLIT_SECRETS_FILE", "/etc/secrets/streamlit_secrets.toml"))
if source.is_file():
    destination = Path(".streamlit/secrets.toml")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    try:
        destination.chmod(0o600)
    except OSError:
        pass

raise SystemExit(subprocess.call([
    sys.executable, "-m", "streamlit", "run", "app.py",
    "--server.address=0.0.0.0", f"--server.port={os.getenv('PORT', '8501')}",
]))
