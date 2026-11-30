import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim import *

make_cert(); backend = start_backend(); dpi = Dpi("B")   # самый «злой» из рабочих режимов
state = f"{D}/state/player.txt"
if os.path.exists(state): os.remove(state)
here = os.path.dirname(os.path.abspath(__file__))
r = subprocess.run([f"{BIN}/ytplay", "--mpv", f"{here}/fake_mpv.py", "--hosts", "localhost", "--ports", "8443",
                    "--probe-ms", "400", "--state", state, "-v", "https://www.youtube.com/watch?v=test"],
                   capture_output=True, text=True, env={**os.environ, "FAKE_CA": CRT}, timeout=40)
dpi.stop()
print("код возврата:", r.returncode); print(r.stdout.strip()); print(r.stderr.strip())
assert r.returncode == 0 and "FAKE_MPV_OK" in r.stdout
assert "tlsrec-3cuts" in r.stderr and "localhost=tlsrec-3cuts" in open(state).read()
# поиск вместо ссылки должен превратиться в ytdl://ytsearch:
r2 = subprocess.run([f"{BIN}/ytplay", "--mpv", "/bin/echo", "--state", state, "кошки", "и", "собаки"],
                    capture_output=True, text=True, timeout=20)
assert "ytdl://ytsearch:кошки и собаки" in r2.stdout, r2.stdout
print("ВСЁ ОК")
