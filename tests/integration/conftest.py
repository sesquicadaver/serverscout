import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

import paramiko
import pytest

from serverscout import connector

IMAGE = "serverscout-test-sshd"
HERE = Path(__file__).parent


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


def _wait_for_ssh(port: int, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                if sock.recv(4) == b"SSH-":
                    return
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError("sshd in the test container did not come up")


@pytest.fixture(scope="session")
def sshd(tmp_path_factory):
    if not _docker_available():
        pytest.skip("docker is not available")

    key = paramiko.RSAKey.generate(2048)
    key_path = tmp_path_factory.mktemp("keys") / "id_rsa"
    key.write_private_key_file(str(key_path))
    pubkey = f"{key.get_name()} {key.get_base64()}"

    subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(HERE)], check=True)
    name = f"serverscout-it-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            *("docker", "run", "-d", "--rm", "--name", name),
            *("-e", f"PUBKEY={pubkey}", "-p", "127.0.0.1::22", IMAGE),
        ],
        check=True,
        capture_output=True,
    )
    try:
        mapped = subprocess.run(
            ["docker", "port", name, "22/tcp"], check=True, capture_output=True, text=True
        ).stdout.splitlines()[0]
        port = int(mapped.rsplit(":", 1)[1])
        _wait_for_ssh(port)
        yield {"host": "127.0.0.1", "port": port, "key": str(key_path)}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


@pytest.fixture
def known_hosts(monkeypatch, tmp_path):
    """Keep the test run away from the real ~/.ssh/known_hosts."""
    path = tmp_path / ".ssh" / "known_hosts"
    monkeypatch.setattr(connector, "KNOWN_HOSTS", path)
    return path
