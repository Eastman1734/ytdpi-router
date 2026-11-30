"""Режим роутера (--sni): Xray присылает CONNECT с голым IP, домен берём из SNI.

Проверяем на имитации DPI (режим A: рвёт соединение, если в первой записи видно имя localhost):
  R1  --sni: CONNECT 127.0.0.1, SNI=localhost  → обход применяется (стратегия подобрана и сохранена)
  R2  --sni: SNI=example.org (не из списка)    → идёт напрямую, стратегии не трогаются
  R3  без --sni: тот же CONNECT с IP           → обхода нет, DPI рвёт соединение (доказывает, что флаг нужен)
  R4  --sni --mark 255                         → работает (метка best-effort)
  R5  --sni, сервер говорит первым (не TLS)    → через 3 с переходим в прямую прокладку, данные не теряются
"""
import os, re, socket, ssl, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

make_cert(); backend = start_backend()
S = f"{D}/state_router"; os.makedirs(S, exist_ok=True)

def fresh(name):
    p = f"{S}/{name}.txt"
    if os.path.exists(p): os.remove(p)
    return p

def connect_ip(proxy_port, target_port=8443):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=15)
    s.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
    head = b""
    while not head.endswith(b"\r\n\r\n"): head += s.recv(1)
    assert b" 200 " in head.split(b"\r\n")[0], head
    return s

def fetch(proxy_port, sni):
    s = connect_ip(proxy_port)
    ctx = ssl.create_default_context(cafile=CRT)
    if sni != "localhost":
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    with ctx.wrap_socket(s, server_hostname=sni) as t:
        t.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        return t.recv(1024)

def proxy(port, state, *extra):
    p = subprocess.Popen([f"{BIN}/ytdpi", "--listen", f"127.0.0.1:{port}", "--hosts", "localhost",
                          "--ports", "8443,9555", "--probe-ms", "400", "--state", state, "-v", *extra],
                         stderr=subprocess.PIPE, text=True)
    time.sleep(0.5); return p

def lines(log, *pfx): return [l for l in log.splitlines() if l.startswith(pfx)]

# --- R1 ---
dpi = Dpi("A"); st = fresh("r1"); p = proxy(18090, st, "--sni")
try:
    r = fetch(18090, "localhost"); assert b"200 OK" in r, r
finally:
    log = stop_proxy(p); dpi.stop()
print("R1:", lines(log, "[sni]", "[ok]", "[fail]", "[learn]"))
assert "[sni] 127.0.0.1:8443 → localhost" in log, log
assert "[ok] localhost:8443" in log and "localhost=" in open(st).read(), log

# --- R2 ---
dpi = Dpi("A"); st = fresh("r2"); p = proxy(18091, st, "--sni")
try:
    r = fetch(18091, "example.org"); assert b"200 OK" in r, r
finally:
    log = stop_proxy(p); dpi.stop()
print("R2:", lines(log, "[direct]", "[ok]", "[fail]"))
assert "[direct] 127.0.0.1:8443 sni=example.org" in log and "[ok]" not in log and "[fail]" not in log, log

# --- R3 ---
dpi = Dpi("A"); st = fresh("r3"); p = proxy(18092, st)
failed = False
try:
    try: fetch(18092, "localhost")
    except Exception: failed = True
finally:
    log = stop_proxy(p); dpi.stop()
print("R3:", lines(log, "[direct]"), "→ соединение оборвано DPI:", failed)
assert failed and "[direct] 127.0.0.1:8443" in log, log

# --- R4 ---
dpi = Dpi("A"); st = fresh("r4"); p = proxy(18093, st, "--sni", "--mark", "255")
try:
    r = fetch(18093, "localhost"); assert b"200 OK" in r, r
finally:
    log = stop_proxy(p); dpi.stop()
print("R4: ok с --mark 255")

# --- R5: сервер говорит первым ---
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9555)); srv.listen(4)
def greet():
    c, _ = srv.accept(); c.sendall(b"HELLO-FROM-SERVER"); time.sleep(1); c.close()
threading.Thread(target=greet, daemon=True).start()
st = fresh("r5"); p = proxy(18094, st, "--sni")
try:
    s = connect_ip(18094, 9555); s.settimeout(8)
    t0 = time.time(); data = s.recv(100); dt = time.time() - t0
finally:
    log = stop_proxy(p); srv.close()
print(f"R5: получено {data!r} через {dt:.1f} с")
assert data == b"HELLO-FROM-SERVER" and 2.5 < dt < 5, (data, dt)
print("ВСЁ ОК")
