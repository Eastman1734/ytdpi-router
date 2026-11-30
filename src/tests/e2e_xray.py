"""Интеграция с настоящим Xray: dokodemo-door (как redirect/tproxy в xkeen, со сниффингом TLS) →
правило по домену → исходящее http на ytdpi → имитация DPI.  Нужен бинарник xray (переменная XRAY).

  X1  sniffing без routeOnly: Xray подставляет в CONNECT имя домена
  X2  sniffing с routeOnly:   Xray шлёт в CONNECT голый IP → ytdpi берёт домен из SNI (--sni)
  X3  домен вне правила идёт мимо ytdpi (outbound direct)
"""
import json, os, socket, ssl, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

XRAY = os.environ.get("XRAY", "xray")
make_cert(); backend = start_backend()

def xray_cfg(port, route_only):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "redirect", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
                      "settings": {"address": "127.0.0.1", "port": 8443, "network": "tcp"},
                      "sniffing": {"enabled": True, "destOverride": ["tls"], "routeOnly": route_only}}],
        "outbounds": [
            {"tag": "ytdpi", "protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": 18080}]}},
            {"tag": "direct", "protocol": "freedom"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "inboundTag": ["redirect"], "outboundTag": "ytdpi", "domain": ["domain:localhost"]},
            {"type": "field", "inboundTag": ["redirect"], "outboundTag": "direct", "network": "tcp,udp"}]},
    }

def fetch(port, sni):
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    ctx = ssl.create_default_context(cafile=CRT)
    if sni != "localhost": ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    with ctx.wrap_socket(s, server_hostname=sni) as t:
        t.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"); return t.recv(1024)

def run(route_only, port):
    cfg = f"{D}/xray_{port}.json"; json.dump(xray_cfg(port, route_only), open(cfg, "w"))
    st = f"{D}/state_xray_{port}.txt"
    if os.path.exists(st): os.remove(st)
    yd = subprocess.Popen([f"{BIN}/ytdpi", "--listen", "127.0.0.1:18080", "--hosts", "localhost", "--ports", "8443",
                           "--probe-ms", "400", "--state", st, "--sni", "-v"], stderr=subprocess.PIPE, text=True)
    xr = subprocess.Popen([XRAY, "run", "-c", cfg], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.5)
    return yd, xr

def stop(yd, xr):
    xr.terminate(); xr.wait(); yd.terminate(); yd.wait(); return yd.stderr.read()

for name, ro, port in (("X1 (routeOnly=false)", False, 12301), ("X2 (routeOnly=true)", True, 12302)):
    dpi = Dpi("A"); yd, xr = run(ro, port)
    err = None
    try:
        r = fetch(port, "localhost"); assert b"200 OK" in r, r          # YouTube-подобный домен: через ytdpi
        if ro:  # без routeOnly Xray подменяет адрес на домен и сам резолвит его — в песочнице example.org недоступен
            r2 = fetch(port, "example.org"); assert b"200 OK" in r2, r2    # другой домен: мимо ytdpi
    except Exception as e:
        err = e
    finally:
        xout = xr.stdout
        log = stop(yd, xr); dpi.stop()
    if err:
        print(name, "ОШИБКА:", repr(err)); print("--- ytdpi ---"); print(log); print("--- xray ---"); print(xout.read()); sys.exit(1)
    keep = [l for l in log.splitlines() if l.startswith(("[dns]", "[sni]", "[ok]", "[fail]", "[direct]", "[learn]"))]
    print(name, keep)
    assert "[ok]" in log and "[learn]" in log, log
    assert "example.org" not in log, "трафик другого домена не должен попадать в ytdpi"
    if ro: assert "[sni] 127.0.0.1:8443 → localhost" in log, "в режиме routeOnly домен должен быть взят из SNI"
    else: assert "[dns] localhost" in log, "без routeOnly Xray должен прислать домен в CONNECT"
print("ВСЁ ОК")
