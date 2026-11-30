"""Мобильный режим: медленный путь, внахлёст, профиль --mobile, IPv4-вперёд и диагностика."""
import os, re, socket, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

make_cert(); backend = start_backend()
S = f"{D}/state"; os.makedirs(S, exist_ok=True)
def fresh(name):
    p = f"{S}/{name}.txt"
    if os.path.exists(p): os.remove(p)
    return p
def run_one(port, mode, *extra, timeout=20):
    dpi = Dpi(mode); p = start_proxy(port, fresh(f"m{port}"), *extra)
    t0 = time.time(); ok = True
    try:
        r = fetch_via_proxy(port, timeout=timeout); ok = b"200 OK" in r
    except Exception as e:
        ok = False
    finally:
        log = stop_proxy(p); dpi.stop()
    return ok, time.time() - t0, log

# --- L1: путь медленный (1 с). Старое поведение: проба 400 мс -> все стратегии «таймаут» -> отказ ---
ok, dt, log = run_one(18090, "L")
print(f"L1 (проба 400 мс, по очереди): ok={ok}, {dt:.1f} с")
assert not ok and "[giveup]" in log, log

# --- L2: мобильные тайм-ауты: первая же стратегия дожидается ответа ---
ok, dt, log = run_one(18091, "L", "--probe-ms", "3000", "--hedge-ms", "400")
print(f"L2 (проба 3 с, внахлёст 400 мс): ok={ok}, {dt:.1f} с")
assert ok and "tlsrec-sni-mid (попытка 1" in log, log
assert dt < 3, dt

# --- B: тихий дроп, нужен 4-й вариант. По очереди ждали бы 3 пробы, внахлёст — нет ---
ok, dt, log = run_one(18092, "B", "--probe-ms", "2000", "--hedge-ms", "100")
print(f"B внахлёст: ok={ok}, {dt:.1f} с")
assert ok and "tlsrec-3cuts (попытка 4" in log, log
assert dt < 1.5, f"внахлёст не ускорил: {dt}"

# --- A: быстрый RST — следующая стратегия стартует сразу, без ожидания hedge ---
ok, dt, log = run_one(18093, "A", "--probe-ms", "3000", "--hedge-ms", "5000")
print(f"A (RST, hedge 5 с): ok={ok}, {dt:.1f} с")
assert ok and dt < 1.5, (ok, dt, log)

# --- профиль --mobile: стартует, пишет режим, явные флаги главнее ---
dpi = Dpi("A"); st = fresh("prof")
p = start_proxy(18094, st, "--mobile", "--dns", "system", "--probe-ms", "800")
try:
    r = fetch_via_proxy(18094); assert b"200 OK" in r
finally:
    log = stop_proxy(p); dpi.stop()
assert "режим: мобильные сети (проба 800 мс, внахлёст 700 мс, DNS: системный)" in log, log
assert "tlsrec-sni-mid (попытка 1" in log, log

# --- DNS: свой UDP-DNS подставляет адрес, системный не нужен ---
fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); fake.bind(("127.0.0.1", 0)); fport = fake.getsockname()[1]
import threading
def dns_srv():
    while True:
        try: data, peer = fake.recvfrom(512)
        except OSError: return
        qtype = data[-4:-2]
        r = bytearray(data); r[2] = 0x81; r[3] = 0x80
        if qtype == b"\x00\x01":
            r[7] = 1; r += bytes([0xC0,0x0C,0,1,0,1,0,0,0,60,0,4,127,0,0,1])
        fake.sendto(bytes(r), peer)
threading.Thread(target=dns_srv, daemon=True).start()
dpi = Dpi("A")
# имя, которого нет в системном DNS, разрешаем через наш сервер (127.0.0.1 — для теста; в бою проверка на подставные адреса включена
# только для доменов из списка, поэтому для не-списочного имени адрес берётся как есть)
p = subprocess.Popen([f"{BIN}/ytdpi", "--listen", "127.0.0.1:18095", "--hosts", "other.test", "--ports", "8443",
                      "--probe-ms", "400", "--dns", f"127.0.0.1:{fport}", "-v"], stderr=subprocess.PIPE, text=True)
time.sleep(0.5)
try:
    s = socket.create_connection(("127.0.0.1", 18095), timeout=10)
    s.sendall(b"CONNECT other.test:8443 HTTP/1.1\r\nHost: other.test\r\n\r\n")
    head = b""
    while not head.endswith(b"\r\n\r\n"): head += s.recv(1)
    assert b" 200 " in head.split(b"\r\n")[0], head
    ctx = ssl.create_default_context(cafile=CRT); ctx.check_hostname = False
    # через CONNECT на «other.test» → 127.0.0.1:8443 (наш Dpi, режим A, SNI другой — пропускается)
    with ctx.wrap_socket(s, server_hostname="localhost") as t:
        t.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"); assert b"200 OK" in t.recv(1024)
finally:
    p.terminate(); p.wait(); log = p.stderr.read(); dpi.stop()
assert "[dns] other.test → 127.0.0.1" in log, log
print("DNS: свой UDP-клиент отработал")

# --- --diagnose запускается и даёт вывод (в песочнице внешней сети нет — важно, что не падает и делает вывод) ---
r = subprocess.run([f"{BIN}/ytdpi", "--diagnose"], capture_output=True, text=True, timeout=240)
print(r.stdout[-900:])
assert r.returncode == 0 and "Вывод:" in r.stdout, (r.stdout, r.stderr)
print("ВСЁ ОК")
