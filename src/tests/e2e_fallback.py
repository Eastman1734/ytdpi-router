"""Запасной путь через SOCKS-вход Xray (настоящий xray, переменная XRAY).

  F1  узел, на котором не работает ни одна стратегия (DPI «D»): giveup → SOCKS5 на Xray → туннель;
      первое соединение дольше, второе идёт сразу (узел помечен глухим), в ytdpi-логе это видно
  F2  узел, который стратегии пробивают (DPI «A»): запасной путь не нужен, [fallback] нет
  F4  TCP до узла не устанавливается (блокировка по IP): вместо 502 соединение уходит в туннель, повторное мгновенно
  F3  запасной вход Xray не поднят: ytdpi не зависает, клиент получает закрытое соединение, а не вечное ожидание

«Туннель» здесь — исходящее freedom с redirect на настоящий TLS-сервер (backend), то есть то, что
в жизни делает VLESS до VDS: доходит туда, куда напрямую не пройти.
"""
import json, os, socket, ssl, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

XRAY = os.environ.get("XRAY", "xray")
make_cert(); backend = start_backend()

def xray_cfg(redirect_port, socks_port, target=8443):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "redirect", "listen": "127.0.0.1", "port": redirect_port, "protocol": "dokodemo-door",
             "settings": {"address": "127.0.0.1", "port": target, "network": "tcp"},
             "sniffing": {"enabled": True, "destOverride": ["tls"], "routeOnly": True}},
            {"tag": "ytdpi-fallback", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": False}},
        ],
        "outbounds": [
            {"tag": "ytdpi", "protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": 18080}]}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "tunnel", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:9443"}},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "inboundTag": ["ytdpi-fallback"], "outboundTag": "tunnel"},
            {"type": "field", "inboundTag": ["redirect"], "outboundTag": "ytdpi", "domain": ["domain:localhost"]},
            {"type": "field", "inboundTag": ["redirect"], "outboundTag": "direct", "network": "tcp,udp"}]},
    }

def fetch(port, sni="localhost"):
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    ctx = ssl.create_default_context(cafile=CRT)
    with ctx.wrap_socket(s, server_hostname=sni) as t:
        t.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"); r = t.recv(1024)
    return r, time.time() - t0

def wait_port(port, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close(); return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"порт {port} не поднялся")

def start(mode, with_socks=True, target=8443):
    dpi = Dpi(mode)
    cfg = f"{D}/xray_fb.json"; json.dump(xray_cfg(12401, 18081 if with_socks else 18999, target), open(cfg, "w"))
    st = f"{D}/state_fb.txt"
    if os.path.exists(st): os.remove(st)
    yd = subprocess.Popen([f"{BIN}/ytdpi", "--listen", "127.0.0.1:18080", "--hosts", "localhost", "--ports", str(target),
                           "--sni", "--fallback", "127.0.0.1:18081", "--probe-ms", "300", "--hedge-ms", "50",
                           "--budget-ms", "800", "--state", st, "-v"], stderr=subprocess.PIPE, text=True)
    xr = subprocess.Popen([XRAY, "run", "-c", cfg], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    wait_port(12401); wait_port(18080)
    return dpi, yd, xr

def stop(dpi, yd, xr):
    xr.terminate(); xr.wait(); yd.terminate(); yd.wait(); dpi.stop(); return yd.stderr.read()

# F1: глухой узел
dpi, yd, xr = start("D")
try:
    r1, t1 = fetch(12401); assert b"200 OK" in r1, r1
    r2, t2 = fetch(12401); assert b"200 OK" in r2, r2
    xout = xr.stdout
finally:
    log = stop(dpi, yd, xr)
keep = [l for l in log.splitlines() if l.startswith(("[sni]", "[ok]", "[giveup]", "[fallback]", "[fail]"))]
print("F1 первое %.2f c, второе %.2f c" % (t1, t2)); print("\n".join(keep[:3] + ["..."] + keep[-3:]))
assert "[giveup]" in log and log.count("[fallback]") == 2, log
assert "узел помечен глухим" in log, log
assert t1 >= 0.3 and t2 < 1.0, (t1, t2)
assert t2 < t1, "повторное соединение должно быть быстрее первого"

# F2: рабочий узел
dpi, yd, xr = start("A")
try:
    r, t = fetch(12401); assert b"200 OK" in r, r
finally:
    log = stop(dpi, yd, xr)
print("F2 %.2f c" % t)
assert "[ok]" in log and "[fallback]" not in log, log

# F3: запасной вход не поднят (Xray слушает другой порт), узел глухой
dpi, yd, xr = start("D", with_socks=False)
try:
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", 12401), timeout=20)
    ctx = ssl.create_default_context(cafile=CRT)
    try:
        with ctx.wrap_socket(s, server_hostname="localhost") as t:
            t.sendall(b"x"); data = t.recv(10)
        ok = bool(data)
    except Exception:
        ok = False
    dt = time.time() - t0
finally:
    log = stop(dpi, yd, xr)
print("F3 закрыто за %.2f c, ok=%s" % (dt, ok))
assert not ok and dt < 10, (ok, dt)
assert "[giveup]" in log and "[fallback-fail]" in log, log

# F4: порт 8499 закрыт (connect получает отказ, как при блокировке по IP), «туннель» ведёт на настоящий сервер
dpi, yd, xr = start("A", target=8499)
try:
    r1, t1 = fetch(12401); assert b"200 OK" in r1, r1
    r2, t2 = fetch(12401); assert b"200 OK" in r2, r2
finally:
    log = stop(dpi, yd, xr)
print("F4 первое %.2f c, второе %.2f c" % (t1, t2))
assert "[connect]" in log and log.count("[fallback]") == 2, log
assert "TCP до адреса не проходил" in log, log
assert "502" not in log
print("ВСЁ ОК")
