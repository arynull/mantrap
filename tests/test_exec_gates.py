import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.gates import GateDenied, GateSession, parse_gates


def alias_pair(tmp_path):
    real = tmp_path / "real" / "tool"
    real.parent.mkdir()
    real.touch()
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    return real, alias


def test_deny_rule_wins_over_later_broad_allow_via_alias(tmp_path):
    real, alias = alias_pair(tmp_path)
    session = GateSession(parse_gates([
        {"match": {"exec.path": str(real)}, "action": "deny"},
        {"match": {"exec.path": "/*"}, "action": "allow"},
    ]))
    with pytest.raises(GateDenied):
        session.check_exec_path(str(alias))


def test_allow_rule_wins_over_later_broad_deny_via_alias(tmp_path):
    real, alias = alias_pair(tmp_path)
    session = GateSession(parse_gates([
        {"match": {"exec.path": str(real)}, "action": "allow"},
        {"match": {"exec.path": "/*"}, "action": "deny"},
    ]))
    assert session.check_exec_path(str(alias)) == "allow"


def test_net_domain_deny_matches_trailing_dot_and_idna_spellings():
    session = GateSession(parse_gates([
        {"match": {"net.domain": "secret.example.com"}, "action": "deny"},
        {"match": {"net.domain": "xn--mnchen-3ya.de"}, "action": "deny"},
    ]))
    assert session.check_net_domain("secret.example.com") == "deny"
    assert session.check_net_domain("secret.example.com.") == "deny"
    assert session.check_net_domain("SECRET.example.com.") == "deny"
    assert session.check_net_domain("münchen.de") == "deny"
    assert session.check_net_domain("münchen.de.") == "deny"
    assert session.check_net_domain("other.example.com.") == "allow"


def test_net_domain_pattern_spellings_are_canonicalized():
    session = GateSession(parse_gates([
        {"match": {"net.domain": "Secret.Example.COM."}, "action": "deny"},
        {"match": {"net.domain": "*.münchen.de"}, "action": "deny"},
    ]))
    assert session.check_net_domain("secret.example.com") == "deny"
    assert session.check_net_domain("www.xn--mnchen-3ya.de") == "deny"
    assert session.check_net_domain("www.münchen.de.") == "deny"


def test_bare_command_matches_sandbox_path_not_host_shim(tmp_path, monkeypatch):
    import mantrap.gates as gates

    sandbox_bin = tmp_path / "sandbox-bin"
    sandbox_bin.mkdir()
    real = sandbox_bin / "curl"
    real.touch(mode=0o755)
    shim_bin = tmp_path / "shim-bin"
    shim_bin.mkdir()
    (shim_bin / "curl").touch(mode=0o755)
    monkeypatch.setattr(gates, "SANDBOX_PATH_DIRS", (str(sandbox_bin),))
    monkeypatch.setenv("PATH", f"{shim_bin}:/usr/bin:/bin")
    session = GateSession(parse_gates([
        {"match": {"exec.path": str(real)}, "action": "deny"},
    ]))
    with pytest.raises(GateDenied):
        session.check_exec_path("curl")
    assert session.check_exec_path("wget") == "allow"


def test_relative_command_matches_sandbox_cwd(tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    tool = work / "tool"
    tool.touch(mode=0o755)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    session = GateSession(parse_gates([
        {"match": {"exec.path": str(tool)}, "action": "deny"},
    ]))
    with pytest.raises(GateDenied):
        session.check_exec_path("./tool", cwd=str(work))


def test_relative_exec_pattern_is_rejected():
    from mantrap.gates import GateError

    for pattern in ("curl", "*/curl", "./curl", "~/bin/curl"):
        with pytest.raises(GateError, match="absolute"):
            parse_gates([{"match": {"exec.path": pattern}, "action": "deny"}])
