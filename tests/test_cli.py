import pytest
from click.testing import CliRunner

from serverscout.cli import scan


def test_help():
    result = CliRunner().invoke(scan, ["--help"])
    assert result.exit_code == 0
    assert "--host" in result.output


def test_connection_error_exits_2(monkeypatch):
    from serverscout import cli

    monkeypatch.setattr(
        cli, "run_scan", lambda servers, report: {"h": {"status": "error", "error": "x"}}
    )
    result = CliRunner().invoke(scan, ["--host", "h"])
    assert result.exit_code == 2


@pytest.mark.parametrize(
    ("findings", "code"),
    [
        ([("ok", "fine")], 0),
        ([("ok", "fine"), ("warn", "meh")], 1),
        ([("critical", "bad")], 1),
    ],
)
def test_exit_code_from_findings(monkeypatch, findings, code):
    from serverscout import cli

    outcome = {"status": "ok", "results": {"ports": findings}}
    monkeypatch.setattr(cli, "run_scan", lambda servers, report: {"h": outcome})
    result = CliRunner().invoke(scan, ["--host", "h", "--json"])
    assert result.exit_code == code


def test_needs_host_or_inventory():
    result = CliRunner().invoke(scan, [])
    assert result.exit_code == 2
    assert "exactly one" in result.output


def test_group_needs_inventory():
    result = CliRunner().invoke(scan, ["--host", "h", "--group", "web"])
    assert result.exit_code == 2


def test_inventory_exit_code_is_worst_host(monkeypatch, tmp_path):
    from serverscout import cli

    inv = tmp_path / "hosts.toml"
    inv.write_text('[[hosts]]\nhost = "a"\n[[hosts]]\nhost = "b"\n', encoding="utf-8")
    outcomes = {
        "a": {"status": "ok", "results": {"ports": [("warn", "x")]}},
        "b": {"status": "error", "error": "down"},
    }
    monkeypatch.setattr(cli, "run_scan", lambda servers, report: outcomes)
    result = CliRunner().invoke(scan, ["--inventory", str(inv), "--json"])
    assert result.exit_code == 2
