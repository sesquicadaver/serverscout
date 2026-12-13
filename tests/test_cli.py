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
