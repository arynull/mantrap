import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.cli import build_parser


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "--approve", "--", "id"],
        ["run", "--dry", "--", "id"],
        ["exec", "--add-writ", "/tmp/out", "--", "id"],
        ["init", "--for"],
        ["keygen", "--rot"],
        ["audit", "--ver"],
        ["rollback", "snap1", "--dry"],
        ["--vers"],
    ],
)
def test_abbreviated_flags_are_rejected(argv):
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(argv)
    assert excinfo.value.code == 2


def test_exact_flags_still_parse():
    args = build_parser().parse_args(
        ["exec", "--approve-all", "--add-write", "/tmp/out", "--", "id"]
    )
    assert args.approve_all is True
    assert args.add_write == ["/tmp/out"]
