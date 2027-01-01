import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.cli import cmd_run


def test_dry_run_missing_env_allow_var_is_clean_error(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("MANTRAP_MISSING_XYZ", raising=False)
    policy = tmp_path / "mantrap.yaml"
    policy.write_text("env:\n  allow: [MANTRAP_MISSING_XYZ]\n", encoding="utf-8")
    assert cmd_run(str(policy), ["true"], dry_run=True) == 2
    assert "MANTRAP_MISSING_XYZ" in capsys.readouterr().err
