# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 ReactOS contributors
"""Run with the paths to smbserver.exe and smbclient.exe, in a scratch directory."""
from pathlib import Path
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def check(server, client):
    work = Path(tempfile.mkdtemp(dir=Path.cwd()))
    share = work / "share"
    share.mkdir()
    payload = os.urandom(1048613)
    (work / "send.bin").write_bytes(payload)
    (work / "empty.bin").write_bytes(b"")
    password = secrets.token_hex(16) + "\n"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = str(probe.getsockname()[1])
    host = "127.0.0.1:" + port

    def run(commands, login=("-U", "lab"), secret=password, name="public", success=True):
        result = subprocess.run([client, *login, "-m", "2.1", "shell", host, name],
                                input=(secret + commands + "\nquit\n").encode(), cwd=work,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25)
        print(result.stdout.decode(errors="replace"), flush=True)
        assert (result.returncode == 0) == success
        if success:
            assert b"SMB dialect 0x0210" in result.stdout
        return result.stdout

    process = subprocess.Popen([server, "-i", "127.0.0.1", "-u", "lab", "public",
                                share, "-p", port], cwd=work, stdin=subprocess.PIPE)
    try:
        process.stdin.write(password.encode())
        process.stdin.close()
        time.sleep(0.6)
        assert process.poll() is None
        run("ls", ("-N",), "", success=False)
        run("ls", secret="incorrect\n", success=False)
        run("ls", ("-U", "other"), success=False)
        run("ls", name="wrong", success=False)
        out = run("mkdir docs\nls\nput send.bin docs/file.bin\n"
                  "put empty.bin docs/empty.bin\nls docs\nget docs/empty.bin zero.bin")
        assert b"docs" in out and b"file.bin" in out and b"empty.bin" in out
        assert (work / "zero.bin").read_bytes() == b""
        assert (share / "docs/file.bin").read_bytes() == payload
        run("put send.bin docs/file.bin", success=False)
        run("rename docs/file.bin docs/empty.bin", success=False)
        assert (share / "docs/empty.bin").read_bytes() == b""
        run("rmdir docs", success=False)
        out = run("rename docs/file.bin docs/renamed.bin\nls docs\nget docs/renamed.bin back.bin")
        assert b"renamed.bin" in out and (work / "back.bin").read_bytes() == payload
        assert not (share / "docs/file.bin").exists()
        run("delete docs/renamed.bin\ndelete docs/empty.bin\nls docs\nrmdir docs\nls")
        assert not list(share.iterdir())
        print("PASS signed SMB 2.1, access checks and", len(payload), "verified bytes")
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)


if __name__ == "__main__":
    check(*(Path(arg).resolve() for arg in sys.argv[1:]))
