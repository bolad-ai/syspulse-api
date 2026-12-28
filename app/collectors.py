import platform
import socket
import ssl
import time
from collections import deque
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
import psutil

from .config import Settings
from .schemas import Interface, Port, Probe, Snapshot, Usage, redact


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


def probe(url: str, timeout: float = 5) -> Probe:
    result = Probe(url=redact(url))
    stage = "dns"
    try:
        parts = urlsplit(url)
        tls = parts.scheme == "https"
        start = time.perf_counter()
        info = socket.getaddrinfo(
            parts.hostname, parts.port or (443 if tls else 80), type=socket.SOCK_STREAM
        )
        result.dns_ms = _ms(start)
        stage = "tcp"
        with socket.socket(*info[0][:3]) as sock:
            sock.settimeout(timeout)
            start = time.perf_counter()
            sock.connect(info[0][4])
            result.tcp_ms = _ms(start)
            if tls:
                stage = "tls"
                start = time.perf_counter()
                context = ssl.create_default_context()
                with context.wrap_socket(sock, server_hostname=parts.hostname):
                    result.tls_ms = _ms(start)
        stage = "http"
        start = time.perf_counter()
        with httpx.stream("GET", url, timeout=timeout, trust_env=False) as response:
            result.status, result.http_ms = response.status_code, _ms(start)
    except Exception as exc:  # a failed probe is data, not a crash
        result.error = f"{stage}: {type(exc).__name__}"
    return result


def listening_ports() -> list[Port]:
    found = {
        (c.laddr.ip, c.laddr.port)
        for c in psutil.net_connections(kind="tcp")
        if c.status == psutil.CONN_LISTEN
    }
    return [Port(address=a, port=p) for a, p in sorted(found, key=lambda x: x[1])][:200]


def tail(path: str, lines: int) -> list[str]:
    with open(path, "rb") as handle:
        size = handle.seek(0, 2)
        handle.seek(max(0, size - 64_000))
        text = handle.read().decode("utf-8", errors="replace")
    # redact before splitting so multi-line private keys are caught
    return [line[:500] for line in deque(redact(text).splitlines(), maxlen=lines)]


def collect(settings: Settings) -> Snapshot:
    warnings: list[str] = []
    try:
        ports = listening_ports()
    except (psutil.AccessDenied, OSError, RuntimeError):
        ports = []
        warnings.append("listening ports unavailable: insufficient permission or OS restriction")

    logs: list[str] = []
    files = settings.log_files[:10]
    for index, path in enumerate(files):
        try:
            logs += tail(path, 200 // len(files))
        except OSError:
            warnings.append(f"log file #{index + 1} could not be read")

    counters = psutil.net_io_counters(pernic=True)
    interfaces = []
    for name, stats in list(psutil.net_if_stats().items())[:100]:
        c = counters.get(name)
        interfaces.append(Interface(
            name=name,
            is_up=stats.isup,
            errors=c.errin + c.errout if c else 0,
            drops=c.dropin + c.dropout if c else 0,
        ))

    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(settings.disk_path)
    return Snapshot(
        collected_at=datetime.now(UTC),
        platform=platform.system(),
        cpu_percent=psutil.cpu_percent(interval=0.2),
        memory=Usage(total_bytes=memory.total, percent=memory.percent),
        disk=Usage(total_bytes=disk.total, percent=disk.percent),
        interfaces=interfaces,
        listening_ports=ports,
        probes=[probe(url) for url in settings.probe_urls[:10]],
        logs=logs,
        warnings=warnings,
    )
