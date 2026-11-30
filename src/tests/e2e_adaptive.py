import os, re, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

make_cert(); backend = start_backend()
S = f"{D}/state"; os.makedirs(S, exist_ok=True)
def fresh(name):
    p = f"{S}/{name}.txt"
    if os.path.exists(p): os.remove(p)
    return p
def n_attempts(log, pat): return len(re.findall(pat, log))
# стратегии, участвующие в автоподборе (case* — только вручную)
N = len([l for l in subprocess.run([f"{BIN}/ytdpi", "--list-strategies"], capture_output=True, text=True).stdout.splitlines()
         if "только вручную" not in l])

# --- A: DPI смотрит только первую запись и рвёт соединение ---
dpi = Dpi("A"); st = fresh("a"); p = start_proxy(18080, st)
try:
    r = fetch_via_proxy(18080); assert b"200 OK" in r
finally:
    log = stop_proxy(p); dpi.stop()
print("A:", [l for l in log.splitlines() if l.startswith(("[ok]", "[fail]", "[learn]"))])
assert "tlsrec-sni-mid (попытка 1" in log, log

# --- B: DPI склеивает две записи и молча дропает; нужно 3 разреза ---
dpi = Dpi("B"); st = fresh("b"); p = start_proxy(18081, st)
try:
    t0 = time.time(); r1 = fetch_via_proxy(18081); d1 = time.time() - t0; assert b"200 OK" in r1
    t0 = time.time(); r2 = fetch_via_proxy(18081); d2 = time.time() - t0; assert b"200 OK" in r2
finally:
    log = stop_proxy(p)
print("B:", [l for l in log.splitlines() if l.startswith(("[ok]", "[fail]", "[learn]"))])
print(f"B: первое соединение {d1:.1f} с (перебор), второе {d2:.1f} с (победитель из кэша)")
assert n_attempts(log, r"\[fail\].*(tlsrec-sni-mid|tlsrec-sni\+1|tlsrec-1) →") == 3, log
assert "tlsrec-3cuts (попытка 4" in log, log
assert "tlsrec-3cuts (попытка 1" in log, log           # второе соединение — сразу победителем
assert "localhost=tlsrec-3cuts" in open(st).read()      # победитель сохранён на диск
assert d2 < d1

# --- B2: перезапуск прокси с тем же файлом состояния — победитель известен сразу ---
p = start_proxy(18082, st)
try:
    r = fetch_via_proxy(18082); assert b"200 OK" in r
finally:
    log2 = stop_proxy(p); dpi.stop()
print("B2:", [l for l in log2.splitlines() if l.startswith(("[ok]", "[fail]"))])
assert "tlsrec-3cuts (попытка 1" in log2 and "[fail]" not in log2, log2

# --- D: DPI дропает всё; клиент должен получить отказ, а не зависнуть навсегда ---
dpi = Dpi("D"); st = fresh("d"); p = start_proxy(18083, st)
t0 = time.time(); failed = False
try:
    fetch_via_proxy(18083, timeout=15)
except Exception as e:
    failed = True
finally:
    log = stop_proxy(p); dpi.stop()
dt = time.time() - t0
print(f"D: отказ за {dt:.1f} с, неудачных попыток: {n_attempts(log, r'\[fail\]')}")
assert failed and "[giveup]" in log and n_attempts(log, r"\[fail\]") == N, log
assert dt < 12, dt

# --- E: фиксированная стратегия — без перебора ---
dpi = Dpi("A"); st = fresh("e")
p = start_proxy(18084, st, "--strategy", "none")
try:
    try: fetch_via_proxy(18084, timeout=6); bad = True
    except Exception: bad = False
finally:
    log = stop_proxy(p)
assert not bad and n_attempts(log, r"\[fail\]") == 1, log
p = start_proxy(18085, st, "--strategy", "tlsrec-sni-mid")
try:
    r = fetch_via_proxy(18085); assert b"200 OK" in r
finally:
    stop_proxy(p); dpi.stop()
print("ВСЁ ОК")
