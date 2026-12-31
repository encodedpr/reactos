# SPDX-License-Identifier: MIT
"""Capture an upstream generator's stdout only after successful completion."""
from pathlib import Path
import subprocess
import sys

output, *args = sys.argv[1:]
Path(output).write_bytes(subprocess.check_output([sys.executable, "-B", *args]))
