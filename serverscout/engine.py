from collections.abc import Callable

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .checks.firewall import Firewall
from .checks.persistence import Persistence
from .checks.ports import Ports
from .checks.ssh_config import SSHConfig
from .connector import Connector
from .reporter import Reporter

# (result key, progress label, runner)
CHECKS: tuple[tuple[str, str, Callable], ...] = (
    ("ports", "ports", lambda conn: Ports(conn).check_vulnerable_ports()),
    ("firewall", "firewall", lambda conn: Firewall(conn).check()),
    ("ssh_config", "SSH config", lambda conn: SSHConfig(conn).check()),
    ("persistence", "persistence", lambda conn: Persistence(conn).check()),
)


def scan_host(server: dict, on_step: Callable[[str], None] | None = None) -> dict:
    """Run all checks against one server and return its status and results."""
    try:
        with Connector(
            host=server["host"],
            user=server.get("user", "root"),
            key_path=server.get("key"),
            password=server.get("password"),
            port=server.get("port", 22),
            accept_new=server.get("accept_new", False),
        ) as conn:
            results = {}
            for key, label, run in CHECKS:
                if on_step:
                    on_step(label)
                results[key] = run(conn)
    except Exception as e:
        return {"status": "error", "error": str(e)}
    return {"status": "ok", "results": results}


def run_scan(servers: list[dict], report: bool = True) -> dict:
    """Scan servers one by one, keyed by host. Optionally print the report."""
    all_results = {}
    progress_console = Console(stderr=True)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=progress_console,
        transient=True,
    ) as progress:
        for server in servers:
            host = server["host"]
            task = progress.add_task(f"Connecting to {host}...", total=None)

            def on_step(label: str, host=host, task=task):
                progress.update(task, description=f"[{host}] Checking {label}...")

            outcome = scan_host(server, on_step)
            progress.remove_task(task)

            if report and outcome["status"] == "ok":
                Reporter(host, outcome["results"]).render()
            all_results[host] = outcome

    return all_results


def exit_code(outcome: dict) -> int:
    """0 clean, 1 findings (warn or critical), 2 scan error."""
    if outcome["status"] == "error":
        return 2
    for findings in outcome["results"].values():
        if any(severity != "ok" for severity, _ in findings):
            return 1
    return 0
