"""Policy loading and validation.

Policy file resolution order:
  1. ``--policy FILE`` when given explicitly.
  2. ``./mantrap.yaml`` in the current working directory.
  3. ``~/.mantrap/mantrap.yaml`` (the data dir may be overridden
     with the ``MANTRAP_DATA_DIR`` environment variable).

Fail-closed: when no file is found, or the file is invalid, the
run is refused before anything executes.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .gates import GateRule, parse_gates

DEFAULT_TIMEOUT_S = 300

KNOWN_TOP_KEYS = {"fs", "env", "limits", "network", "secrets", "gates"}
KNOWN_FS_KEYS = {"read", "write"}
KNOWN_ENV_KEYS = {"allow"}
KNOWN_LIMIT_KEYS = {
    "timeout",
    "memory",
    "cpu_seconds",
    "nproc",
    "seccomp",
    "audit_max_mb",
}
SECCOMP_LEVELS = ("off", "default", "strict")
NETWORK_MODES = {"none", "host", "allowlist"}
NETWORK_DNS = {"host", "off"}
KNOWN_NETWORK_KEYS = {
    "mode",
    "allow_domains",
    "allow_plain_http",
    "allow_ports",
    "dns",
    "dns_pin_ttl",
    "allow_private_ips",
}
SECRET_SOURCES = ("env", "file", "keyring")
PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
SECRET_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DEFAULT_ALLOW_PORTS = [443]
# Seconds a resolved name stays pinned to the IP set of its first
# lookup. 0 disables pinning (per-request resolution). The minimum
# meaningful non-zero value is 1 second.
DEFAULT_DNS_PIN_TTL = 60


class PolicyError(ValueError):
    """Raised when a policy file is missing or invalid."""


class _PolicyLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys.

    PyYAML otherwise keeps the last value silently, so a repeated
    ``network:`` block or gate ``action:`` would override the first
    one without any sign the policy said two different things.
    Merge keys keep their usual meaning: an explicit key may still
    override a merged one.
    """

    def __init__(self, stream):
        super().__init__(stream)
        self._checked_nodes = set()

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            self._reject_duplicate_keys(node, self._checked_nodes)
        return super().construct_mapping(node, deep=deep)

    def _reject_duplicate_keys(self, node, seen_nodes):
        if id(node) in seen_nodes:
            return
        seen_nodes.add(id(node))
        seen_keys = set()
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                merged = (
                    value_node.value
                    if isinstance(value_node, yaml.SequenceNode)
                    else [value_node]
                )
                for subnode in merged:
                    if isinstance(subnode, yaml.MappingNode):
                        self._reject_duplicate_keys(subnode, seen_nodes)
                continue
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen_keys
            except TypeError:
                continue
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key {key!r} in policy",
                    key_node.start_mark,
                )
            seen_keys.add(key)


@dataclass
class NetworkPolicy:
    """Validated `network` section of the policy."""

    mode: str = "none"
    allow_domains: list[str] = field(default_factory=list)
    allow_plain_http: bool = False
    allow_ports: list[int] = field(default_factory=lambda: [443])
    dns: str = "host"
    dns_pin_ttl: int = DEFAULT_DNS_PIN_TTL
    allow_private_ips: bool = False


@dataclass
class Policy:
    """A validated policy document."""

    fs_read: list[str] = field(default_factory=list)
    fs_write: list[str] = field(default_factory=list)
    env_allow: list[str] = field(default_factory=list)
    timeout: int | float = DEFAULT_TIMEOUT_S
    memory: int | None = None
    cpu_seconds: int | None = None
    nproc: int | None = None
    seccomp: str = "default"
    audit_max_mb: int | float = 512
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    secrets: dict[str, dict[str, str]] = field(default_factory=dict)
    gates: list[GateRule] = field(default_factory=list)
    source: str = ""


def data_dir() -> Path:
    """User state directory (audit log lives here)."""
    override = os.environ.get("MANTRAP_DATA_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".mantrap"


def resolve_policy_path(explicit: str | None) -> Path:
    """Return the policy file to use, or raise PolicyError."""
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise PolicyError(f"policy file not found: {path}")
        return path
    local = Path.cwd() / "mantrap.yaml"
    if local.is_file():
        return local
    fallback = data_dir() / "mantrap.yaml"
    if fallback.is_file():
        return fallback
    raise PolicyError(
        "no policy file found: looked for ./mantrap.yaml and "
        f"{fallback} (pass --policy FILE or run `mantrap init`)"
    )


def validate_write_path(raw: str, key: str) -> str:
    """Validate one writable path; return its normalized form.

    Fail-closed on relative paths, ".." components, and
    nonexistent paths. Shared by the policy parser and the
    `exec --add-write` CLI flag so both enforce the same rule.
    """
    if not os.path.isabs(raw):
        raise PolicyError(f"policy path must be absolute: {key} entry {raw!r}")
    # Reject ".." outright: "resolve outside themselves" is
    # undecidable textually once symlinks are involved, so any
    # parent-component is fail-closed rather than normalized away.
    if ".." in raw.split("/"):
        raise PolicyError(f"policy path must not contain '..': {key} entry {raw!r}")
    normalized = os.path.normpath(raw)
    if not os.path.exists(normalized):
        raise PolicyError(f"policy path does not exist: {key} entry {raw!r}")
    return normalized


def _check_path_list(entries: object, key: str) -> list[str]:
    if entries is None:
        return []
    if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
        raise PolicyError(f"policy key {key!r} must be a list of strings")
    return [validate_write_path(raw, key) for raw in entries]


def load_policy(path: Path) -> tuple[Policy, str]:
    """Load and validate a policy file.

    Returns (policy, sha256_hex_of_file_bytes).
    """
    import hashlib

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
    digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        data = yaml.load(raw_bytes.decode("utf-8"), Loader=_PolicyLoader)
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise PolicyError(f"invalid YAML in {path}: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError(f"policy {path} must be a mapping at top level")
    unknown = set(data) - KNOWN_TOP_KEYS
    if unknown:
        raise PolicyError(
            f"unknown policy key(s): {', '.join(sorted(map(str, unknown)))}"
        )

    fs = data.get("fs", {})
    if fs is None:
        fs = {}
    if not isinstance(fs, dict):
        raise PolicyError("policy key 'fs' must be a mapping")
    unknown_fs = set(fs) - KNOWN_FS_KEYS
    if unknown_fs:
        raise PolicyError(
            "unknown policy key(s) under 'fs': "
            + ", ".join(sorted(map(str, unknown_fs)))
        )

    env = data.get("env", {})
    if env is None:
        env = {}
    if not isinstance(env, dict):
        raise PolicyError("policy key 'env' must be a mapping")
    unknown_env = set(env) - KNOWN_ENV_KEYS
    if unknown_env:
        raise PolicyError(
            "unknown policy key(s) under 'env': "
            + ", ".join(sorted(map(str, unknown_env)))
        )

    limits = data.get("limits", {})
    if limits is None:
        limits = {}
    if not isinstance(limits, dict):
        raise PolicyError("policy key 'limits' must be a mapping")
    unknown_limits = set(limits) - KNOWN_LIMIT_KEYS
    if unknown_limits:
        raise PolicyError(
            "unknown policy key(s) under 'limits': "
            + ", ".join(sorted(map(str, unknown_limits)))
        )

    allow = env.get("allow", [])
    if allow is None:
        allow = []
    if not isinstance(allow, list) or not all(isinstance(e, str) for e in allow):
        raise PolicyError("policy key 'env.allow' must be a list of strings")
    for name in allow:
        if "*" in name:
            raise PolicyError(
                "policy key 'env.allow' does not support wildcards "
                f"(got {name!r}); list each variable explicitly"
            )
        if (
            not name
            or not (name[0].isalpha() or name[0] == "_")
            or not all(c.isalnum() or c == "_" for c in name)
        ):
            raise PolicyError(
                f"invalid environment variable name in 'env.allow': {name!r}"
            )

    timeout = limits.get("timeout", DEFAULT_TIMEOUT_S)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
    ):
        raise PolicyError("policy key 'limits.timeout' must be a finite number")
    if timeout <= 0:
        raise PolicyError("policy key 'limits.timeout' must be positive")

    seccomp = limits.get("seccomp", "default")
    if seccomp is False:
        # YAML 1.1 parses an unquoted `off` as boolean False; the
        # intent is unambiguous, so accept it.
        seccomp = "off"
    if not isinstance(seccomp, str) or seccomp not in SECCOMP_LEVELS:
        raise PolicyError(
            "policy key 'limits.seccomp' must be one of "
            f"{list(SECCOMP_LEVELS)} (got {seccomp!r})"
        )

    audit_max_mb = limits.get("audit_max_mb", 512)
    if audit_max_mb is None:
        audit_max_mb = 512
    if (
        isinstance(audit_max_mb, bool)
        or not isinstance(audit_max_mb, (int, float))
        or not math.isfinite(audit_max_mb)
    ):
        raise PolicyError(
            "policy key 'limits.audit_max_mb' must be a finite number "
            "(0 disables the cap)"
        )
    if audit_max_mb < 0:
        raise PolicyError(
            "policy key 'limits.audit_max_mb' must be non-negative (0 disables the cap)"
        )

    network = data.get("network", {})

    def _opt_int(key: str) -> int | None:
        value = limits.get(key)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise PolicyError(f"policy key 'limits.{key}' must be an integer")
        if value <= 0:
            raise PolicyError(f"policy key 'limits.{key}' must be positive")
        return value

    if network is None:
        network = {}
    if not isinstance(network, dict):
        raise PolicyError("policy key 'network' must be a mapping")
    unknown_net = set(network) - KNOWN_NETWORK_KEYS
    if unknown_net:
        raise PolicyError(
            "unknown policy key(s) under 'network': "
            + ", ".join(sorted(map(str, unknown_net)))
        )
    mode = network.get("mode", "none")
    if mode not in NETWORK_MODES:
        raise PolicyError(
            "policy key 'network.mode' must be one of "
            f"{sorted(NETWORK_MODES)} (got {mode!r})"
        )
    allow_domains = network.get("allow_domains", [])
    if allow_domains is None:
        allow_domains = []
    if not isinstance(allow_domains, list) or not all(
        isinstance(e, str) and e for e in allow_domains
    ):
        raise PolicyError(
            "policy key 'network.allow_domains' must be a list of non-empty strings"
        )
    allow_plain_http = network.get("allow_plain_http", False)
    if not isinstance(allow_plain_http, bool):
        raise PolicyError("policy key 'network.allow_plain_http' must be a boolean")
    allow_ports = network.get("allow_ports", [443])
    if allow_ports is None:
        allow_ports = [443]
    if (
        not isinstance(allow_ports, list)
        or not allow_ports
        or any(
            isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535
            for p in allow_ports
        )
    ):
        raise PolicyError(
            "policy key 'network.allow_ports' must be a non-empty list "
            "of port numbers (1-65535)"
        )
    dns = network.get("dns", "host")
    if dns is False:
        # YAML 1.1 parses an unquoted `off` as boolean False.
        dns = "off"
    if dns not in NETWORK_DNS:
        raise PolicyError(
            "policy key 'network.dns' must be one of "
            f"{sorted(NETWORK_DNS)} (got {dns!r})"
        )
    dns_pin_ttl = network.get("dns_pin_ttl", DEFAULT_DNS_PIN_TTL)
    if dns_pin_ttl is None:
        dns_pin_ttl = DEFAULT_DNS_PIN_TTL
    if isinstance(dns_pin_ttl, bool) or not isinstance(dns_pin_ttl, int):
        raise PolicyError(
            "policy key 'network.dns_pin_ttl' must be a "
            "non-negative integer number of seconds (default 60, "
            f"minimum 1, 0 disables pinning) (got {dns_pin_ttl!r})"
        )
    if dns_pin_ttl < 0:
        raise PolicyError(
            "policy key 'network.dns_pin_ttl' must be >= 0 (0 disables DNS pinning)"
        )
    allow_private_ips = network.get("allow_private_ips", False)
    if not isinstance(allow_private_ips, bool):
        raise PolicyError("policy key 'network.allow_private_ips' must be a boolean")

    raw_secrets = data.get("secrets", {})
    if raw_secrets is None:
        raw_secrets = {}
    if not isinstance(raw_secrets, dict):
        raise PolicyError("policy key 'secrets' must be a mapping")
    secrets: dict[str, dict[str, str]] = {}
    for name, entry in raw_secrets.items():
        if not isinstance(name, str) or not SECRET_NAME_RE.match(name):
            raise PolicyError(
                f"invalid secret name {name!r}: must match [A-Za-z_][A-Za-z0-9_]*"
            )
        if (
            not isinstance(entry, dict)
            or len(entry) != 1
            or next(iter(entry)) not in SECRET_SOURCES
        ):
            raise PolicyError(
                f"secret {name!r}: must map exactly one source kind "
                f"({', '.join(SECRET_SOURCES)}) to a non-empty string"
            )
        kind, arg = next(iter(entry.items()))
        if not isinstance(arg, str) or not arg:
            raise PolicyError(
                f"secret {name!r}: source argument must be a non-empty string"
            )
        if name in allow:
            raise PolicyError(
                f"secret {name!r} also appears in 'env.allow': "
                "a variable has exactly one source of truth"
            )
        secrets[name] = {kind: arg}

    reserved = {"PATH"}
    if mode == "allowlist":
        reserved.update(PROXY_ENV_VARS)
    for name in allow:
        if name in reserved:
            raise PolicyError(
                f"'env.allow' may not list {name!r}: mantrap sets it "
                "inside the sandbox itself"
            )
    for name in secrets:
        if name in reserved:
            raise PolicyError(
                f"secret {name!r} is reserved: mantrap sets it "
                "inside the sandbox itself"
            )

    gates = parse_gates(data.get("gates"))

    policy = Policy(
        fs_read=_check_path_list(fs.get("read"), "fs.read"),
        fs_write=_check_path_list(fs.get("write"), "fs.write"),
        env_allow=list(allow),
        timeout=timeout,
        memory=_opt_int("memory"),
        cpu_seconds=_opt_int("cpu_seconds"),
        nproc=_opt_int("nproc"),
        seccomp=seccomp,
        audit_max_mb=audit_max_mb,
        network=NetworkPolicy(
            mode=mode,
            allow_domains=list(allow_domains),
            allow_plain_http=allow_plain_http,
            allow_ports=list(allow_ports),
            dns=dns,
            dns_pin_ttl=dns_pin_ttl,
            allow_private_ips=allow_private_ips,
        ),
        secrets=secrets,
        gates=gates,
        source=str(path),
    )
    return policy, digest
