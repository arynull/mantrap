import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.policy import PolicyError, load_policy


@pytest.mark.parametrize("key", ["timeout", "audit_max_mb"])
@pytest.mark.parametrize("value", [".inf", "-.inf", ".nan"])
def test_non_finite_limits_rejected(tmp_path, key, value):
    policy = tmp_path / "mantrap.yaml"
    policy.write_text(f"limits:\n  {key}: {value}\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="finite"):
        load_policy(policy)


def test_finite_limits_still_accepted(tmp_path):
    policy = tmp_path / "mantrap.yaml"
    policy.write_text("limits:\n  timeout: 30.5\n  audit_max_mb: 0\n", encoding="utf-8")
    loaded, _ = load_policy(policy)
    assert loaded.timeout == 30.5
    assert loaded.audit_max_mb == 0
