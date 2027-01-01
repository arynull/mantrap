import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.policy import PolicyError, load_policy


def _load(tmp_path, text):
    policy = tmp_path / "mantrap.yaml"
    policy.write_text(text, encoding="utf-8")
    return load_policy(policy)


@pytest.mark.parametrize(
    "text",
    [
        "network:\n  mode: none\nnetwork:\n  mode: host\n",
        "network:\n  mode: none\n  mode: host\n",
        "gates:\n"
        "  - match: {exec.path: /usr/bin/curl}\n"
        "    action: deny\n"
        "    action: allow\n",
        "secrets:\n  TOKEN: {env: A}\n  TOKEN: {env: B}\n",
    ],
)
def test_duplicate_keys_rejected(tmp_path, text):
    with pytest.raises(PolicyError, match="duplicate key"):
        _load(tmp_path, text)


def test_merge_key_override_still_accepted(tmp_path):
    loaded, _ = _load(
        tmp_path,
        "network: &net\n  mode: none\n  dns: host\nlimits:\n  timeout: 30\n",
    )
    assert loaded.network.mode == "none"


def test_merge_source_override_accepted(tmp_path):
    loaded, _ = _load(
        tmp_path,
        "network:\n  <<: {mode: none}\n  mode: host\n",
    )
    assert loaded.network.mode == "host"
