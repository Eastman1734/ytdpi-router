"""Имитация «злого» DPI на loopback для проверки перебора стратегий.

Режимы:
  A — смотрит только первую TLS-запись; если в ней целиком имя сервера — рвёт соединение
  B — склеивает две первые записи; если имя видно — молча дропает (клиент ждёт таймаут)
  D — дропает всё
  L — медленный путь (мобильная сеть): пропускает всё, но ответ приходит через 1 с
Всё, что прошло проверку, пересылается на настоящий TLS-сервер (backend).
"""
import os, socket, ssl, subprocess, threading, time

D = "/tmp/ytdpi_e2e"; os.makedirs(D, exist_ok=True)
CRT, KEY = f"{D}/c.pem", f"{D}/k.pem"
BIN = os.environ.get("YTDPI_BIN") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "debug")
SECRET = b"localhost"

def make_cert():
    if not os.path.exists(CRT):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", KEY, "-out", CRT,
                        "-days", "365", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)

def recvn(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d: raise EOFError
        buf += d
    return buf

def listener(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(16); return s

def start_backend(port=9443):
    make_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CRT, KEY)
    srv = listener(port)
    def one(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as t:
                t.recv(1024); t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        except Exception: pass
    def loop():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception: pass
    try: b.shutdown(socket.SHUT_WR)
    except Exception: pass

class Dpi:
    def __init__(self, mode, port=8443, backend=9443):
        self.mode, self.backend = mode, backend
        self.srv = listener(port)
        threading.Thread(target=self.loop, daemon=True).start()
    def stop(self):
        try: self.srv.shutdown(socket.SHUT_RDWR)   # будит поток, застрявший в accept()
        except OSError: pass
        self.srv.close(); time.sleep(0.1)
    def loop(self):
        while True:
            try: c, _ = self.srv.accept()
            except OSError: return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()
    def hang(self, c):
        time.sleep(6); c.close()
    def handle(self, c):
        try:
            c.settimeout(8)
            def rec():
                h = recvn(c, 5); return h, recvn(c, int.from_bytes(h[3:5], "big"))
            h1, p1 = rec(); raw, seen = h1 + p1, p1
            if self.mode == "D": return self.hang(c)
            if self.mode == "L": time.sleep(1.0)
            if SECRET in p1:
                if self.mode == "A": c.close(); return
                return self.hang(c)
            if self.mode == "B":
                h2, p2 = rec(); raw += h2 + p2; seen += p2
                if SECRET in seen: return self.hang(c)
            be = socket.create_connection(("127.0.0.1", self.backend)); be.sendall(raw)
            t = threading.Thread(target=pipe, args=(be, c), daemon=True); t.start()
            pipe(c, be); t.join(2)
        except Exception:
            try: c.close()
            except Exception: pass

def fetch_via_proxy(proxy_port, target_port=8443, timeout=15):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.sendall(f"CONNECT localhost:{target_port} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    head = b""
    while not head.endswith(b"\r\n\r\n"): head += s.recv(1)
    assert b" 200 " in head.split(b"\r\n")[0], head
    ctx = ssl.create_default_context(cafile=CRT)
    with ctx.wrap_socket(s, server_hostname="localhost") as t:
        t.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        return t.recv(1024)

def start_proxy(port, state, *extra):
    p = subprocess.Popen([f"{BIN}/ytdpi", "--listen", f"127.0.0.1:{port}", "--hosts", "localhost",
                          "--ports", "8443", "--probe-ms", "400", "--state", state, "-v", *extra],
                         stderr=subprocess.PIPE, text=True)
    time.sleep(0.5); return p

def stop_proxy(p):
    p.terminate(); p.wait(); return p.stderr.read()
