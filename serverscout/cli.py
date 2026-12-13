import json
import sys

import click
from rich.console import Console

from .engine import run_scan


@click.command()
@click.option("--host", required=True, help="Server IP or hostname")
@click.option("--user", default="root", help="SSH user (default: root)")
@click.option("--key", default=None, help="Path to private key")
@click.option("--password", default=None, help="SSH password")
@click.option("--port", default=22, show_default=True, help="SSH port")
@click.option(
    "--accept-new",
    is_flag=True,
    help="Trust and save unknown host keys (changed keys are still rejected)",
)
@click.option("--json", "as_json", is_flag=True, help="Output results as JSON")
def scan(host, user, key, password, port, accept_new, as_json):
    """Scan a remote server for security vulnerabilities and suspicious activity."""
    server = {
        "host": host,
        "user": user,
        "key": key,
        "password": password,
        "port": port,
        "accept_new": accept_new,
    }
    outcome = run_scan([server], report=not as_json)[host]

    if as_json:
        click.echo(json.dumps({host: outcome}, indent=2))
    elif outcome["status"] == "error":
        Console(stderr=True).print(f"[red]{host}: {outcome['error']}[/red]")

    if outcome["status"] == "error":
        sys.exit(2)


if __name__ == "__main__":
    scan()
