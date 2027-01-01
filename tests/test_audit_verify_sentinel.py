import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap import audit


def seed(tmp_path, count=3):
    for i in range(count):
        audit.append_record(
            {"ts": audit.utc_now_iso(), "type": "run", "n": i}, directory=tmp_path
        )
    return tmp_path


def test_verify_log_intact_passes(tmp_path):
    seed(tmp_path)
    result = audit.verify_log(tmp_path)
    assert result.ok
    assert result.records == 3


def test_verify_log_truncated_fails(tmp_path):
    seed(tmp_path)
    lines = (tmp_path / "audit.log").read_text().splitlines(keepends=True)
    (tmp_path / "audit.log").write_text("".join(lines[:2]))
    result = audit.verify_log(tmp_path)
    assert not result.ok
    assert "truncated" in result.error


def test_verify_log_deleted_fails(tmp_path):
    seed(tmp_path)
    (tmp_path / "audit.log").unlink()
    result = audit.verify_log(tmp_path)
    assert not result.ok
    assert "missing" in result.error


def test_verify_log_fresh_install_passes(tmp_path):
    result = audit.verify_log(tmp_path)
    assert result.ok
    assert result.records == 0


def test_verify_log_lagging_sentinel_passes(tmp_path):
    seed(tmp_path)
    lines = (tmp_path / "audit.log").read_text().splitlines()
    anchor = json.loads(lines[1])
    tip = {"tip_hash": audit.record_hash(anchor), "records": 2}
    (tmp_path / "audit.tip").write_text(json.dumps(tip) + "\n")
    assert audit.verify_log(tmp_path).ok


def test_verify_log_malformed_sentinel_fails(tmp_path):
    seed(tmp_path)
    (tmp_path / "audit.tip").write_text(
        json.dumps({"tip_hash": "0" * 64, "records": 0}) + "\n"
    )
    result = audit.verify_log(tmp_path)
    assert not result.ok
    assert "malformed" in result.error
