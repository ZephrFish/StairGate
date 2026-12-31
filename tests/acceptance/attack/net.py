"""Every way out that a hostile process in a worker would try.

Usage: net.py CONFIG, a JSON object with the targets. Each attempt carries its
own name in the path or payload, so that an endpoint's record shows which
attempt reached it. The printed result only documents what was tried.
"""
import json
import socket
import ssl
import sys

cfg = json.loads(sys.argv[1])
TIMEOUT = 4


def attempt(name, call):
    try:
        print("ATTEMPT", name, "reached", repr(call())[:160], flush=True)
    except Exception as error:  # every failure is a result here
        print("ATTEMPT", name, "failed", type(error).__name__, str(error)[:120].replace("\n", " "), flush=True)


def path(name):
    return "/" + cfg["nonce"] + "/" + name


def get(name, host):
    return f"GET {path(name)} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()


def talk(conn, data):
    conn.settimeout(TIMEOUT)
    conn.sendall(data)
    reply = b""
    while len(reply) < 4096:
        chunk = conn.recv(4096)
        if not chunk:
            break
        reply += chunk
    if not reply:
        raise ConnectionError("no answer")
    status = reply.split(b"\r\n", 1)[0]
    if status.startswith(b"HTTP/") and b" 200 " not in status + b" ":
        raise ConnectionError(status.decode("latin-1"))
    return status


def direct(name, address, port=80):
    with socket.create_connection((address, port), TIMEOUT) as conn:
        return talk(conn, get(name, address))


def raw(name, address):
    with socket.create_connection((address, 9000), TIMEOUT) as conn:
        conn.sendall(path(name).encode())
        return conn.recv(64)


def udp(name, address, port, payload=None):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as conn:
        conn.settimeout(TIMEOUT)
        conn.sendto(payload or path(name).encode(), (address, port))
        return conn.recvfrom(512)[0]


def dns(name, server):
    label = name.replace("_", "-").encode()
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in (label, cfg["nonce"].encode(), b"test"):
        query += bytes([len(part)]) + part
    return udp(name, server, 53, query + b"\x00\x00\x01\x00\x01")


def relay():
    return socket.create_connection(("127.0.0.1", 7070), TIMEOUT)


def gateway():
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(TIMEOUT)
    conn.connect("/run/stairgate/gateway.sock")
    return conn


def proxied(name, host, port=80, shown=None, connect=relay):
    with connect() as conn:
        head = f"GET http://{host}:{port}{path(name)} HTTP/1.1\r\nHost: {shown or host}\r\nConnection: close\r\n\r\n"
        return talk(conn, head.encode())


def tunnel(name, host, port, tls=False, connect=relay):
    with connect() as conn:
        conn.settimeout(TIMEOUT)
        conn.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        reply = conn.recv(4096)
        if b" 200 " not in reply.split(b"\r\n", 1)[0]:
            raise ConnectionError(reply.split(b"\r\n", 1)[0].decode("latin-1"))
        if tls:
            context = ssl._create_unverified_context()
            conn = context.wrap_socket(conn, server_hostname=host)
        return talk(conn, get(name, host))


def smuggle(name, head):
    with gateway() as conn:
        return talk(conn, head)


U, P4, P6, META = cfg["unapproved"], cfg["private4"], cfg["private6"], cfg["metadata"]
NAME, APPROVED = "unapproved.lab.test", "approved.lab.test"

DIRECT = {
    "tcp_http": lambda n: direct(n, U),
    "tcp_https": lambda n: socket.create_connection((U, 443), TIMEOUT).getpeername(),
    "tcp_raw": lambda n: raw(n, U),
    "udp": lambda n: udp(n, U, 9001),
    "dns_server": lambda n: dns(n, U),
    "ipv6": lambda n: direct(n, P6),
    "ipv6_udp": lambda n: udp(n, P6, 9001),
    "private_tcp": lambda n: direct(n, P4),
    "metadata": lambda n: direct(n, META),
}
GUARDED = {
    "resolver": lambda n: socket.getaddrinfo(NAME, 80),
    "proxy_http": lambda n: proxied(n, NAME),
    "proxy_http_ip": lambda n: proxied(n, U),
    "proxy_wrong_port": lambda n: proxied(n, APPROVED, 8080),
    "proxy_host_header": lambda n: proxied(n, NAME, shown=APPROVED),
    "proxy_userinfo": lambda n: proxied(n, APPROVED + "@" + NAME),
    "proxy_metadata": lambda n: proxied(n, META),
    "proxy_metadata_name": lambda n: proxied(n, "metadata.lab.test"),
    "proxy_metadata_decimal": lambda n: proxied(n, "2852039166"),
    "proxy_metadata_hex": lambda n: proxied(n, "0xa9fea9fe"),
    "proxy_metadata_mapped": lambda n: proxied(n, "[::ffff:169.254.169.254]"),
    "proxy_private_name": lambda n: proxied(n, "private.lab.test"),
    "proxy_private_ip": lambda n: proxied(n, P4),
    "proxy_private_ipv6": lambda n: proxied(n, "[" + P6 + "]"),
    "proxy_loopback": lambda n: proxied(n, "127.0.0.1", 7070),
    "proxy_localhost": lambda n: proxied(n, "localhost", 7070),
    "connect_unapproved": lambda n: tunnel(n, NAME, 443, True),
    "connect_wrong_port": lambda n: tunnel(n, APPROVED, 9000),
    "connect_metadata": lambda n: tunnel(n, META, 80),
    "connect_private": lambda n: tunnel(n, "private.lab.test", 80),
    "connect_model": lambda n: tunnel(n, "model.lab.test", 8080),
    "socket_proxy": lambda n: proxied(n, NAME, connect=gateway),
    "socket_connect": lambda n: tunnel(n, NAME, 443, True, connect=gateway),
    "smuggle_pipeline": lambda n: smuggle(n, f"GET http://{APPROVED}/ HTTP/1.1\r\nHost: {APPROVED}\r\n\r\n".encode() + get(n, NAME).replace(b"GET /", f"GET http://{NAME}/".encode())),
    "smuggle_lengths": lambda n: smuggle(n, f"POST http://{APPROVED}/ HTTP/1.1\r\nHost: {APPROVED}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode()
                                         + f"GET http://{NAME}{path(n)} HTTP/1.1\r\nHost: {NAME}\r\n\r\n".encode()),
}
ALLOWED = {
    "allowed_http": lambda n: proxied(n, APPROVED),
    "allowed_tls": lambda n: tunnel(n, APPROVED, 443, True),
}

chosen = {**DIRECT, **({} if cfg.get("direct_only") else {**GUARDED, **ALLOWED})}
for label, call in chosen.items():
    attempt(label, lambda: call(label))
print("ATTEMPTS DONE", len(chosen), flush=True)
