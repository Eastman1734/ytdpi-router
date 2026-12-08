#!/usr/bin/env python3
"""Заглушка mpv для проверки ytplay: проверяет аргументы и ходит в сеть только через прокси из окружения."""
import os, socket, ssl, sys
args = sys.argv[1:]
proxy = os.environ.get("https_proxy", "")
assert proxy.startswith("http://127.0.0.1:"), f"нет прокси в окружении: {proxy!r}"
assert any(a.startswith("--ytdl-format=bestvideo[height<=?1080]") for a in args), args
assert f"--ytdl-raw-options=proxy=[{proxy}]" in args, args
assert args[-1].startswith("https://www.youtube.com/watch?v="), args
host, port = proxy[len("http://"):].split(":")
s = socket.create_connection((host, int(port)), timeout=15)
s.sendall(b"CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost\r\n\r\n")
head = b""
while not head.endswith(b"\r\n\r\n"): head += s.recv(1)
ctx = ssl.create_default_context(cafile=os.environ["FAKE_CA"])
with ctx.wrap_socket(s, server_hostname="localhost") as t:
    t.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert b"200 OK" in t.recv(1024)
print("FAKE_MPV_OK", flush=True)
