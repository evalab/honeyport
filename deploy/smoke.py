"""Probe a Honeyport container through its shared network namespace."""

import json
import socket
import struct

with open("/config.json", encoding="utf-8") as config_file:
    config = json.load(config_file)

ports = {
    listener["module"]: listener["port"]
    for listener in config["listeners"]
    if listener.get("transport", "tcp") == "tcp"
}
expected = {
    "http", "ssh", "ftp", "smtp", "imap", "redis", "mysql",
    "postgres", "mongo", "docker", "vnc", "rdp", "smb",
}
assert ports.keys() == expected


def connect(name):
    conn = socket.create_connection((config["listen_ip"], ports[name]), timeout=3)
    conn.settimeout(3)
    return conn


for name in ports:
    with connect(name):
        print("connected", name)

with connect("ftp") as conn:
    assert conn.recv(128).startswith(b"220")
    conn.sendall(b"USER demo\r\n")
    assert conn.recv(128).startswith(b"331")
    conn.sendall(b"PASS secret\r\n")
    assert conn.recv(128).startswith(b"530")

with connect("smtp") as conn:
    assert conn.recv(128).startswith(b"220")
    conn.sendall(b"AUTH PLAIN ZGVtbw==\r\n")
    assert conn.recv(128).startswith(b"535")

with connect("imap") as conn:
    assert conn.recv(128).startswith(b"* OK")
    conn.sendall(b"A1 LOGIN demo secret\r\n")
    assert conn.recv(128).startswith(b"A1 NO")

with connect("redis") as conn:
    conn.sendall(b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n")
    assert conn.recv(128).startswith(b"-WRONGPASS")

for path, status in (("/wp-login.php", b"403"), ("/api/login", b"401")):
    with connect("http") as conn:
        request = f"POST {path} HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"
        conn.sendall(request.encode())
        assert status in conn.recv(256).split(b"\r\n", 1)[0]

with connect("docker") as conn:
    conn.sendall(b"POST /containers/create HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n")
    assert b"403" in conn.recv(256).split(b"\r\n", 1)[0]

with connect("vnc") as conn:
    assert conn.recv(12) == b"RFB 003.008\n"
    conn.sendall(b"RFB 003.008\n")
    assert conn.recv(2) == b"\x01\x02"
    conn.sendall(b"\x02")
    assert len(conn.recv(16)) == 16
    conn.sendall(b"\x00" * 16)
    assert conn.recv(4) == b"\x00\x00\x00\x01"

syn = bytearray(1132)
struct.pack_into("<I", syn, 0, 0xffffffff)
struct.pack_into("<H", syn, 6, 1)
struct.pack_into("<I", syn, 8, 1234)
struct.pack_into("<H", syn, 12, 1132)
struct.pack_into("<H", syn, 14, 1132)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
    conn.settimeout(3)
    conn.sendto(syn, (config["listen_ip"], ports["rdp"]))
    reply, _ = conn.recvfrom(2048)
    assert len(reply) == len(syn)
    assert struct.unpack_from("<H", reply, 6)[0] == 5

print("all smoke checks passed")
