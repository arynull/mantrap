import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mantrap.policy import NetworkPolicy
from mantrap.proxy import FilteringProxy


class FakeConn:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data


def make_proxy(monkeypatch, resolved, allow_private_ips=False):
    for name in list(os.environ):
        if "proxy" in name.lower():
            monkeypatch.delenv(name, raising=False)
    records = []
    cfg = NetworkPolicy(
        mode="allowlist",
        allow_domains=["example.com"],
        allow_ports=[443],
        allow_private_ips=allow_private_ips,
    )
    proxy = FilteringProxy(
        cfg,
        audit_append=records.append,
        resolver_fn=lambda host: resolved,
    )
    attempts = []
    proxy.connect_upstream = lambda ips, port: attempts.append((ips, port)) or None
    return proxy, records, attempts


def test_dns_answer_pointing_at_metadata_ip_is_denied(monkeypatch):
    proxy, records, attempts = make_proxy(monkeypatch, ["100.100.100.200"])
    conn = FakeConn()
    proxy.handle_connect(conn, "example.com", 443)
    assert conn.sent.startswith(b"HTTP/1.1 403")
    assert records[-1]["reason"] == "metadata_blocklisted"
    assert attempts == []


def test_metadata_ip_stays_denied_with_allow_private_ips(monkeypatch):
    proxy, records, attempts = make_proxy(
        monkeypatch, ["169.254.169.254"], allow_private_ips=True
    )
    conn = FakeConn()
    proxy.handle_connect(conn, "example.com", 443)
    assert conn.sent.startswith(b"HTTP/1.1 403")
    assert records[-1]["reason"] == "metadata_blocklisted"
    assert attempts == []


def test_dns_answer_in_shared_address_space_is_denied(monkeypatch):
    proxy, records, attempts = make_proxy(monkeypatch, ["100.64.1.5"])
    conn = FakeConn()
    proxy.handle_connect(conn, "example.com", 443)
    assert conn.sent.startswith(b"HTTP/1.1 403")
    assert records[-1]["reason"] == "private_ip"
    assert attempts == []


def test_public_dns_answer_still_goes_through(monkeypatch):
    proxy, records, attempts = make_proxy(monkeypatch, ["93.184.216.34"])
    proxy.handle_connect(FakeConn(), "example.com", 443)
    assert attempts == [(["93.184.216.34"], 443)]
