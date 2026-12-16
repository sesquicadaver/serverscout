from .engine import run_scan


def scan(servers: list[dict], report: bool = True) -> dict:
    """
    Scan one or more servers for security vulnerabilities.

    Args:
        servers: list of dicts with keys:
                 host (required), user (default: root),
                 key, password, port (default: 22),
                 accept_new (default: False)
        report:  print Rich report to stdout (default: True)

    Returns:
        dict keyed by host:port with status and scan results per section

    Example:
        from serverscout import scan

        results = scan([
            {"host": "1.2.3.4", "key": "~/.ssh/id_rsa"},
            {"host": "5.6.7.8", "password": "mypass"},
        ])
    """
    return run_scan(servers, report=report)
