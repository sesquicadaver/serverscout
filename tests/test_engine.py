import pytest

from serverscout import engine, scan


class StubConnector:
    fail = False

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def __enter__(self):
        if self.fail:
            raise OSError("connection refused")
        return self

    def __exit__(self, *_):
        pass


@pytest.fixture
def stub_checks(monkeypatch):
    monkeypatch.setattr(engine, "Connector", StubConnector)
    monkeypatch.setattr(
        engine,
        "CHECKS",
        (
            ("ports", "ports", lambda conn: [("ok", "no open ports")]),
            ("firewall", "firewall", lambda conn: [("warn", "no rules")]),
        ),
    )
    StubConnector.fail = False
    yield
    StubConnector.fail = False


def test_scan_host_ok(stub_checks):
    steps = []
    outcome = engine.scan_host({"host": "h1"}, steps.append)
    assert outcome == {
        "status": "ok",
        "results": {
            "ports": [("ok", "no open ports")],
            "firewall": [("warn", "no rules")],
        },
    }
    assert steps == ["ports", "firewall"]


def test_scan_host_connection_error(stub_checks):
    StubConnector.fail = True
    outcome = engine.scan_host({"host": "h1"})
    assert outcome == {"status": "error", "error": "connection refused"}


def test_run_scan_keeps_going_after_error(stub_checks, monkeypatch):
    def flaky(server, on_step=None):
        if server["host"] == "bad":
            return {"status": "error", "error": "boom"}
        return {"status": "ok", "results": {}}

    monkeypatch.setattr(engine, "scan_host", flaky)
    results = scan([{"host": "bad"}, {"host": "good"}], report=False)
    assert results["bad"]["status"] == "error"
    assert results["good"]["status"] == "ok"
