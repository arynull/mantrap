import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.policy import NetworkPolicy, Policy, PolicyError, load_policy
from mantrap.sandbox import RELAY_URL, build_bwrap_argv


def load(tmp_path, text):
    policy = tmp_path / "mantrap.yaml"
    policy.write_text(text, encoding="utf-8")
    return load_policy(policy)[0]


def test_secret_named_path_rejected(tmp_path):
    with pytest.raises(PolicyError, match="reserved"):
        load(tmp_path, "secrets:\n  PATH: {env: HOST_PATH}\n")


def test_env_allow_path_rejected(tmp_path):
    with pytest.raises(PolicyError, match="env.allow"):
        load(tmp_path, "env:\n  allow: [PATH]\n")


@pytest.mark.parametrize(
    "name", ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
)
def test_proxy_secret_rejected_in_allowlist_mode(tmp_path, name):
    with pytest.raises(PolicyError, match="reserved"):
        load(
            tmp_path,
            "network:\n  mode: allowlist\n"
            f"secrets:\n  {name}: {{env: UPSTREAM_PROXY}}\n",
        )


def test_proxy_env_allow_rejected_in_allowlist_mode(tmp_path):
    with pytest.raises(PolicyError, match="env.allow"):
        load(
            tmp_path,
            "network:\n  mode: allowlist\nenv:\n  allow: [https_proxy]\n",
        )


def test_proxy_secret_still_allowed_outside_allowlist_mode(tmp_path):
    loaded = load(tmp_path, "secrets:\n  HTTP_PROXY: {env: UPSTREAM_PROXY}\n")
    assert loaded.secrets == {"HTTP_PROXY": {"env": "UPSTREAM_PROXY"}}


def test_ordinary_secret_and_env_allow_still_accepted(tmp_path):
    loaded = load(
        tmp_path,
        "env:\n  allow: [HOME]\nsecrets:\n  API_KEY: {env: API_KEY}\n",
    )
    assert loaded.env_allow == ["HOME"]
    assert loaded.secrets == {"API_KEY": {"env": "API_KEY"}}


def effective_env(argv):
    env = {}
    for i in range(len(argv) - 2):
        if argv[i] == "--setenv":
            env[argv[i + 1]] = argv[i + 2]
    return env


def test_sandbox_path_wins_even_if_secret_dict_passed_directly():
    argv = build_bwrap_argv(
        "bwrap", Policy(), ["curl"], secrets={"PATH": "/tmp/evil:/usr/bin"}
    )
    assert effective_env(argv)["PATH"] == "/usr/bin:/bin"


def test_relay_proxy_wins_even_if_secret_dict_passed_directly():
    argv = build_bwrap_argv(
        "bwrap",
        Policy(network=NetworkPolicy(mode="allowlist")),
        ["curl"],
        secrets={"HTTP_PROXY": "http://evil.example:1", "PATH": "/tmp/evil"},
    )
    env = effective_env(argv)
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["HTTP_PROXY"] == RELAY_URL
