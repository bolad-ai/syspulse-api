import socket
from types import SimpleNamespace as NS

import psutil

from app import collectors
from app.config import Settings
from app.schemas import Probe, redact


def test_collect_with_mocked_os(monkeypatch, tmp_path):
    log = tmp_path / "app.log"
    log.write_text("login from 10.1.2.3 password=hunter2\n")
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 12.5)
    monkeypatch.setattr(psutil, "virtual_memory", lambda: NS(total=100, percent=50.0))
    monkeypatch.setattr(psutil, "disk_usage", lambda p: NS(total=200, percent=91.0))
    monkeypatch.setattr(psutil, "net_if_stats", lambda: {"eth0": NS(isup=True)})
    monkeypatch.setattr(psutil, "net_io_counters", lambda pernic: {})

    def denied(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    monkeypatch.setattr(collectors, "probe", lambda url: Probe(url=url, status=200))
    snap = collectors.collect(Settings(_env_file=None, log_files=[str(log)]))
    assert snap.disk.percent == 91.0
    assert snap.logs == ["login from [IP] password=[SECRET]"]
    assert snap.warnings


def test_dns_failure_is_reported(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror()

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert collectors.probe("https://nope.invalid").error == "dns: gaierror"


def test_redaction():
    raw = (
        "Authorization: Bearer abc.def api_key='xyz 123' a@b.com "
        "192.168.0.5:22 fe80::1ff:fe23:4567:890a postgres://u:pw@db at 12:34:56"
    )
    out = redact(raw)
    leaks = ["abc.def", "xyz", "a@b.com", "192.168", "fe80", "u:pw"]
    assert not any(leak in out for leak in leaks)
    assert "12:34:56" in out and "[IP]:22" in out


def test_net_connections_runtime_error_adds_warning(monkeypatch):
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 5.0)
    monkeypatch.setattr(psutil, "virtual_memory", lambda: NS(total=100, percent=25.0))
    monkeypatch.setattr(psutil, "disk_usage", lambda p: NS(total=200, percent=30.0))
    monkeypatch.setattr(psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(psutil, "net_io_counters", lambda pernic: {})

    def fail_runtime(kind):
        raise RuntimeError("GetExtendedTcpTable failed")

    monkeypatch.setattr(psutil, "net_connections", fail_runtime)
    monkeypatch.setattr(collectors, "probe", lambda url: Probe(url=url, status=200))
    snap = collectors.collect(Settings(_env_file=None))
    assert snap.listening_ports == []
    assert any("listening ports unavailable" in w for w in snap.warnings)
