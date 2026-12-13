import pytest

from serverscout.inventory import InventoryError, load_inventory

SAMPLE = """
[defaults]
user = "deploy"
key = "~/.ssh/id_rsa"

[[hosts]]
host = "10.0.0.1"
groups = ["web"]

[[hosts]]
host = "10.0.0.2"
user = "root"
port = 2222
groups = ["db"]
"""


@pytest.fixture
def inv(tmp_path):
    def write(text=SAMPLE):
        path = tmp_path / "hosts.toml"
        path.write_text(text, encoding="utf-8")
        return path

    return write


def test_defaults_are_merged(inv):
    servers = load_inventory(inv())
    assert servers == [
        {"host": "10.0.0.1", "user": "deploy", "key": "~/.ssh/id_rsa"},
        {"host": "10.0.0.2", "user": "root", "key": "~/.ssh/id_rsa", "port": 2222},
    ]


def test_group_filter(inv):
    servers = load_inventory(inv(), group="db")
    assert [s["host"] for s in servers] == ["10.0.0.2"]


def test_unknown_group_is_an_error(inv):
    with pytest.raises(InventoryError, match="no hosts in group"):
        load_inventory(inv(), group="nope")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[[hosts]]\nport = 22\n", "without 'host'"),
        ('[[hosts]]\nhost = "a"\nbogus = 1\n', "unknown keys"),
        ('[[hosts]]\nhost = "a"\n[[hosts]]\nhost = "a"\n', "duplicate host"),
        ("[defaults]\nuser = 'x'\n", "no \\[\\[hosts\\]\\]"),
        ("[defaults]\nhost = 'x'\n[[hosts]]\nhost = 'a'\n", "unknown keys in \\[defaults\\]"),
        ("not toml [", "cannot read inventory"),
    ],
)
def test_invalid_inventory(inv, text, message):
    with pytest.raises(InventoryError, match=message):
        load_inventory(inv(text))


def test_missing_file(tmp_path):
    with pytest.raises(InventoryError, match="cannot read inventory"):
        load_inventory(tmp_path / "missing.toml")
