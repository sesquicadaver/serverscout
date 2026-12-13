import tomllib
from pathlib import Path

HOST_KEYS = {"host", "user", "key", "password", "port", "accept_new", "groups"}


class InventoryError(ValueError):
    pass


def load_inventory(path: str | Path, group: str | None = None) -> list[dict]:
    """Read a TOML inventory and return server dicts for the scan engine."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise InventoryError(f"cannot read inventory {path}: {e}") from e

    defaults = data.get("defaults", {})
    hosts = data.get("hosts", [])
    unknown = set(defaults) - (HOST_KEYS - {"host", "groups"})
    if unknown:
        raise InventoryError(f"unknown keys in [defaults]: {sorted(unknown)}")
    if not hosts:
        raise InventoryError("inventory has no [[hosts]] entries")

    servers = []
    seen = set()
    for entry in hosts:
        unknown = set(entry) - HOST_KEYS
        if unknown:
            raise InventoryError(f"unknown keys in host entry: {sorted(unknown)}")
        if "host" not in entry:
            raise InventoryError("host entry without 'host'")
        if entry["host"] in seen:
            raise InventoryError(f"duplicate host: {entry['host']}")
        seen.add(entry["host"])

        groups = entry.get("groups", [])
        if group and group not in groups:
            continue
        server = {**defaults, **{k: v for k, v in entry.items() if k != "groups"}}
        servers.append(server)

    if not servers:
        raise InventoryError(f"no hosts in group '{group}'")
    return servers
