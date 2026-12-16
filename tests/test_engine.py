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
    assert results["bad:22"]["status"] == "error"
    assert results["good:22"]["status"] == "ok"


def test_ports_on_one_host_stay_separate(stub_checks):
    results = scan(
        [{"host": "h", "port": 22}, {"host": "h", "port": 2222}],
        report=False,
    )
    assert set(results) == {"h:22", "h:2222"}
    assert all(item["status"] == "ok" for item in results.values())


def test_duplicate_target_is_an_error(stub_checks):
    results = scan([{"host": "h"}, {"host": "h"}], report=False)
    assert results == {"h:22": {"status": "error", "error": "duplicate target h:22"}}


def test_missing_host_does_not_abort_the_batch(stub_checks):
    results = scan([{}, {"host": "h"}], report=False)
    assert results["h:22"]["status"] == "ok"
    assert results["<invalid-1>"]["status"] == "error"
    assert "no host" in results["<invalid-1>"]["error"]
