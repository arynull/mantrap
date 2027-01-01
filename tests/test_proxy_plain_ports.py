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


def make_proxy(monkeypatch, allow_ports):
    for name in list(os.environ):
        if "proxy" in name.lower():
            monkeypatch.delenv(name, raising=False)
    records = []
    cfg = NetworkPolicy(
        mode="allowlist",
        allow_domains=["example.com"],
        allow_plain_http=True,
        allow_ports=allow_ports,
    )
    proxy = FilteringProxy(
        cfg,
        audit_append=records.append,
        resolver_fn=lambda host: ["93.184.216.34"],
    )
    attempts = []
    proxy.connect_upstream = lambda ips, port: attempts.append(port) or None
    return proxy, records, attempts


def test_plain_http_explicit_port_outside_allow_ports_is_denied(monkeypatch):
    proxy, records, attempts = make_proxy(monkeypatch, [443])
    conn = FakeConn()
    proxy.handle_plain(conn, "GET", "http://example.com:2375/version", [])
    assert conn.sent.startswith(b"HTTP/1.1 403")
    assert records[-1]["reason"] == "port_not_allowed"
    assert attempts == []


def test_plain_http_default_port_and_listed_port_still_go_through(monkeypatch):
    proxy, records, attempts = make_proxy(monkeypatch, [443, 8080])
    for target in ("http://example.com/", "http://example.com:8080/"):
        proxy.handle_plain(FakeConn(), "GET", target, [])
    assert attempts == [80, 8080]
