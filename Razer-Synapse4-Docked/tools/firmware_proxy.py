"""One optional CONNECT target. Normal requests keep the existing local route."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import ssl
import stat
import tempfile
import threading

HOST = "apps.razer.com"
TARGET = HOST + ":443"
LAN = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
slots = threading.BoundedSemaphore(3)


def client_ip(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped
    if ip is None or not any(ip in block for block in LAN):
        raise ValueError("Use the client PC's private IPv4 address")
    return str(ip)


def preference():
    import usage
    return usage.control() / 'firmware-proxy-ip'


def allowed_client(policy):
    try:
        with os.fdopen(os.open(policy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_size > 16:
                return None
            return client_ip(handle.read(17).decode("ascii").strip())
    except (OSError, ValueError):
        return None


def set_client(policy, address):
    if address is None:
        policy.unlink(missing_ok=True)
        return
    value = client_ip(address)
    fd, name = tempfile.mkstemp(dir=policy.parent, prefix=".client-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(value + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, policy)
    finally:
        Path(name).unlink(missing_ok=True)


def permitted(handler, policy, enabled):
    if (handler.command != "CONNECT" or not enabled() or handler.request_version not in ("HTTP/1.0", "HTTP/1.1")
            or handler.path.lower() != TARGET
            or isinstance(handler.connection, ssl.SSLSocket)):
        return False
    try:
        peer = client_ip(handler.client_address[0])
    except ValueError:
        return False
    if peer != allowed_client(policy):
        return False
    fields = handler.headers
    hosts = fields.get_all("Host", [])
    if len(hosts) != 1 or hosts[0].lower() not in (HOST, TARGET):
        return False
    return not fields.defects and all(
        key.lower() in ("host", "connection", "proxy-connection", "user-agent", "accept")
        and all(32 <= ord(c) <= 126 for c in value)
        for key, value in fields.items()
    )


def connect(handler, policy, enabled, dial_public, peek_name, relay):
    """Call only from the existing plaintext HTTP listener, before host routing."""
    if handler.command != "CONNECT":
        return False
    handler.close_connection = True
    handler.farm_read = True

    def finish(status):
        handler.send_response_only(status)
        handler.send_header("Content-Length", "0")
        handler.send_header("Connection", "close")
        handler.end_headers()
        return True

    if not permitted(handler, policy, enabled):
        return finish(403)
    if not slots.acquire(blocking=False):
        return finish(503)
    try:
        try:
            upstream = dial_public(HOST)
        except (OSError, ValueError, RuntimeError):
            return finish(502)
        with upstream:
            if not permitted(handler, policy, enabled):
                return finish(403)
            handler.send_response_only(200, "Connection Established")
            handler.end_headers()
            handler.wfile.flush()
            client = handler.connection
            client.settimeout(6)
            try:
                if peek_name(client) != HOST:
                    return True
                if permitted(handler, policy, enabled):
                    relay(client, upstream, HOST)
            except (OSError, ValueError, EOFError):
                pass
    finally:
        slots.release()
    return True
