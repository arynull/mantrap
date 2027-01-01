import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.gates import GateDenied, GateSession, parse_gates


def session():
    return GateSession(parse_gates([
        {"match": {"fs.write": "/tmp"}, "action": "allow"},
        {"match": {"fs.write": "/etc"}, "action": "deny"},
    ]))


def test_allowed_mount_does_not_skip_later_denied_mount():
    with pytest.raises(GateDenied):
        session().check_fs_writes(["/tmp", "/etc"])


def test_denied_mount_first_still_denied():
    with pytest.raises(GateDenied):
        session().check_fs_writes(["/etc", "/tmp"])


def test_allowed_mounts_pass():
    assert session().check_fs_writes(["/tmp", "/var/tmp"]) == "allow"
