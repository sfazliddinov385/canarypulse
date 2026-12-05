"""One-command bootstrap for a fresh Python 3.11+ checkout."""

import os
import subprocess
import sys
import venv
from pathlib import Path

root = Path(__file__).resolve().parent
envdir = root / ".venv"
python = envdir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
if not python.exists():
    venv.EnvBuilder(with_pip=True).create(envdir)
subprocess.run([str(python), "-m", "pip", "install", "-e", ".[dev]"], cwd=root, check=True)
subprocess.run([str(python), "-m", "eval.reproduce", *sys.argv[1:]], cwd=root, check=True)
