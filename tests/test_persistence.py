from serverscout.checks.persistence import Persistence


def test_crontab_user_is_quoted(fake_conn):
    conn = fake_conn({"getent passwd": "bob; rm -rf /\n"})
    Persistence(conn).check()
    cron_calls = [c for c in conn.calls if c.startswith("crontab")]
    assert cron_calls == ["crontab -u 'bob; rm -rf /' -l 2>/dev/null"]
