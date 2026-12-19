import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server as s3_server  # noqa: E402


def new_config(home):
    """A config on two neighbouring free ports."""
    while True:
        with socket.socket() as a, socket.socket() as b:
            a.bind(("127.0.0.1", 0))
            port = a.getsockname()[1]
            try:
                b.bind(("127.0.0.1", port + 1))
            except (OSError, OverflowError):
                continue
        return s3_server.load_config(home, port)


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    home = tmp_path_factory.mktemp("server")
    config = new_config(home)
    with s3_server.running(home, config):
        yield config


@pytest.fixture
def own_server(tmp_path):
    """A stopped server whose data the test may damage."""
    home = tmp_path / "home"
    return home, new_config(home)
