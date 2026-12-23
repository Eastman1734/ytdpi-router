//! Сетевые помощники: DNS (системный и свой UDP-клиент) и параллельное
//! подключение с приоритетом IPv4.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep_until, timeout, Instant as TInstant},
};

/// Метка (SO_MARK) для исходящих соединений; 0 — не ставить. Нужна на роутере, чтобы
/// правила перехвата (xkeen/Xray) пропускали трафик самого ytdpi и не гнали его обратно в туннель.
static SOCK_MARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn set_sock_mark(m: u32) {
    SOCK_MARK.store(m, std::sync::atomic::Ordering::Relaxed);
}

/// TCP-подключение с учётом метки сокета (только Linux/Android; ошибки метки не фатальны).
pub(crate) async fn connect_marked(a: SocketAddr) -> io::Result<TcpStream> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mark = SOCK_MARK.load(std::sync::atomic::Ordering::Relaxed);
        if mark != 0 {
            let sock = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
            let _ = socket2::SockRef::from(&sock).set_mark(mark);
            return sock.connect(a).await;
        }
    }
    TcpStream::connect(a).await
}

pub(crate) fn rand64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(t);
    h.finish()
}

/// Адрес, который для публичного сайта быть не может: DNS подменили или это локальная сеть.
pub fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_private()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 (CGNAT)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

// ---------- DNS по UDP ----------

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

fn build_query(id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]);
    Some(q)
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *b.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

/// None — чужой пакет (не наш id), Some(пусто) — ответ без адресов или с ошибкой.
fn parse_response(id: u16, qtype: u16, b: &[u8]) -> Option<Vec<IpAddr>> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([b[2], b[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return Some(vec![]);
    }
    let (qd, an) = (be16(b, 4)?, be16(b, 6)?);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)? + 4;
    }
    let mut out = vec![];
    for _ in 0..an {
        i = skip_name(b, i)?;
        let t = be16(b, i)?;
        let l = be16(b, i + 8)?;
        let d = i + 10;
        let data = b.get(d..d + l)?;
        match (t, l) {
            (1, 4) if qtype == 1 => out.push(IpAddr::from([data[0], data[1], data[2], data[3]])),
            (28, 16) if qtype == 28 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(data);
                out.push(IpAddr::from(a));
            }
            _ => {}
        }
        i = d + l;
    }
    Some(out)
}

/// Один запрос A (или AAAA) к указанному DNS-серверу по UDP: две попытки по `per_try`.
pub async fn dns_udp(server: SocketAddr, host: &str, v6: bool, per_try: Duration) -> io::Result<Vec<IpAddr>> {
    let qtype = if v6 { 28 } else { 1 };
    let id = rand64() as u16;
    let q = build_query(id, host, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "некорректное имя"))?;
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    let mut buf = [0u8; 1500];
    for _ in 0..2 {
        sock.send(&q).await?;
        let end = Instant::now() + per_try;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match timeout(left, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(v) = parse_response(id, qtype, &buf[..n]) {
                        return Ok(v);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "DNS не ответил"))
}

/// Один запрос A (или AAAA) по TCP через SOCKS5-прокси (запасной путь): путь до DNS-сервера идёт внутри туннеля,
/// провайдер не видит запрос и не может подменить ответ.
pub async fn dns_tcp_via(
    proxy: &str,
    auth: Option<&(String, String)>,
    server: SocketAddr,
    host: &str,
    v6: bool,
    total: Duration,
) -> io::Result<Vec<IpAddr>> {
    let qtype = if v6 { 28 } else { 1 };
    let id = rand64() as u16;
    let q = build_query(id, host, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "некорректное имя"))?;
    let work = async {
        let mut s = crate::socks5_connect(proxy, &server.ip().to_string(), server.port(), auth).await?;
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend(&q);
        s.write_all(&m).await?;
        let mut l = [0u8; 2];
        s.read_exact(&mut l).await?;
        let mut b = vec![0u8; u16::from_be_bytes(l) as usize];
        s.read_exact(&mut b).await?;
        parse_response(id, qtype, &b).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "чужой ответ DNS"))
    };
    timeout(total, work).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS через туннель не ответил"))?
}

/// Серверы из /etc/resolv.conf (только адреса). Нужны статическому бинарнику на роутере:
/// системный getaddrinfo в нём недоступен, а свой UDP-клиент работает без libc-резолвера.
pub fn parse_resolv_conf(txt: &str) -> Vec<SocketAddr> {
    txt.lines()
        .filter_map(|l| {
            let l = l.split('#').next()?.trim();
            let mut it = l.split_whitespace();
            if it.next()? != "nameserver" {
                return None;
            }
            let ip: IpAddr = it.next()?.split('%').next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

pub async fn system_lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    Ok(lookup_host((host, 0)).await?.map(|s| s.ip()).collect())
}

/// Куда ходить за DNS через туннель: SOCKS5-прокси запасного пути и публичные серверы.
pub struct Tunnel {
    pub proxy: String,
    pub auth: Option<(String, String)>,
    pub servers: Vec<SocketAddr>,
}

/// Столько ответ считается свежим.
const FRESH: Duration = Duration::from_secs(120);
/// Столько ещё отдаём старый ответ из туннеля сразу, обновляя его в фоне: запрос через туннель стоит полсекунды и больше,
/// а клиент всё это время ждёт соединения.
const STALE: Duration = Duration::from_secs(3600);

type Cache = Mutex<HashMap<String, (Instant, Vec<IpAddr>, &'static str)>>;

pub struct Resolver {
    servers: Vec<SocketAddr>,
    ipv4_only: bool,
    tunnel: Option<Arc<Tunnel>>,
    cache: Arc<Cache>,
    /// имена, которые сейчас обновляются в фоне
    refreshing: Arc<Mutex<HashSet<String>>>,
}

/// Убирает повторы, при необходимости IPv6 и подставные адреса; IPv4 ставит вперёд.
fn clean(v: Vec<IpAddr>, ipv4_only: bool, filter_bogon: bool) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = vec![];
    for ip in v {
        if ipv4_only && ip.is_ipv6() {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if filter_bogon && out.iter().any(|ip| !is_bogon(*ip)) {
        out.retain(|ip| !is_bogon(*ip));
    }
    out.sort_by_key(|ip| ip.is_ipv6());
    out
}

/// Спрашивает серверы туннеля по очереди. `Some(пусто)` — туннель ответил, что адресов нет; `None` — не ответил.
async fn ask_tunnel(t: &Tunnel, ipv4_only: bool, host: &str, filter_bogon: bool) -> Option<Vec<IpAddr>> {
    let mut answered = false;
    for s in &t.servers {
        let a = dns_tcp_via(&t.proxy, t.auth.as_ref(), *s, host, false, Duration::from_millis(3000));
        let aaaa = async {
            if ipv4_only {
                Ok(vec![])
            } else {
                dns_tcp_via(&t.proxy, t.auth.as_ref(), *s, host, true, Duration::from_millis(3000)).await
            }
        };
        let (a, b) = tokio::join!(a, aaaa);
        answered |= a.is_ok() || b.is_ok();
        let mut v = a.unwrap_or_default();
        v.extend(b.unwrap_or_default());
        let v = clean(v, ipv4_only, filter_bogon);
        if !v.is_empty() {
            return Some(v);
        }
    }
    answered.then(Vec::new)
}

impl Resolver {
    pub fn new(servers: Vec<SocketAddr>, ipv4_only: bool) -> Self {
        Resolver { servers, ipv4_only, tunnel: None, cache: Default::default(), refreshing: Default::default() }
    }

    /// Имена сначала разрешаются через туннель; прямой путь остаётся на случай, когда туннель не отвечает.
    pub fn with_tunnel(mut self, t: Tunnel) -> Self {
        self.tunnel = Some(Arc::new(t));
        self
    }

    fn clean(&self, v: Vec<IpAddr>, filter_bogon: bool) -> Vec<IpAddr> {
        clean(v, self.ipv4_only, filter_bogon)
    }

    /// Обновляет ответ в фоне; не больше одного обновления на имя. Туннель не ответил — старый ответ остаётся.
    fn refresh(&self, t: Arc<Tunnel>, key: String, filter_bogon: bool) {
        if !self.refreshing.lock().unwrap().insert(key.clone()) {
            return;
        }
        let (cache, refreshing, ipv4_only) = (self.cache.clone(), self.refreshing.clone(), self.ipv4_only);
        tokio::spawn(async move {
            match ask_tunnel(&t, ipv4_only, &key, filter_bogon).await {
                Some(v) if !v.is_empty() => {
                    cache.lock().unwrap().insert(key.clone(), (Instant::now(), v, "туннель"));
                }
                Some(_) => {
                    cache.lock().unwrap().remove(&key);
                }
                None => {}
            }
            refreshing.lock().unwrap().remove(&key);
        });
    }

    pub async fn lookup(&self, host: &str, filter_bogon: bool) -> io::Result<Vec<IpAddr>> {
        Ok(self.lookup_src(host, filter_bogon).await?.0)
    }

    /// То же, что `lookup`, и откуда взят ответ: «кэш», «туннель» или «прямой».
    pub async fn lookup_src(&self, host: &str, filter_bogon: bool) -> io::Result<(Vec<IpAddr>, &'static str)> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((vec![ip], "прямой"));
        }
        let key = host.to_ascii_lowercase();
        let cached = self.cache.lock().unwrap().get(&key).cloned();
        if let Some((at, v, src)) = cached {
            let age = at.elapsed();
            if age < FRESH {
                return Ok((v, if src == "туннель" { "туннель (кэш)" } else { "кэш" }));
            }
            if let Some(t) = &self.tunnel {
                if src == "туннель" && age < STALE {
                    self.refresh(t.clone(), key, filter_bogon);
                    return Ok((v, "туннель (кэш)"));
                }
            }
        }
        if let Some(t) = &self.tunnel {
            match ask_tunnel(t, self.ipv4_only, &key, filter_bogon).await {
                Some(v) if !v.is_empty() => {
                    self.cache.lock().unwrap().insert(key, (Instant::now(), v.clone(), "туннель"));
                    return Ok((v, "туннель"));
                }
                // туннель ответил, что адресов нет: так и есть, прямой путь (его ответ могли подменить) не спрашиваем
                Some(_) => return Ok((vec![], "туннель")),
                None => {}
            }
        }
        let mut found = vec![];
        for s in &self.servers {
            let a = dns_udp(*s, &key, false, Duration::from_millis(1200));
            let aaaa = async {
                if self.ipv4_only {
                    Ok(vec![])
                } else {
                    dns_udp(*s, &key, true, Duration::from_millis(1200)).await
                }
            };
            let (a, b) = tokio::join!(a, aaaa);
            let mut v = a.unwrap_or_default();
            v.extend(b.unwrap_or_default());
            let v = self.clean(v, filter_bogon);
            if !v.is_empty() {
                found = v;
                break;
            }
        }
        if found.is_empty() {
            found = self.clean(system_lookup(&key).await?, filter_bogon);
        }
        if !found.is_empty() {
            self.cache.lock().unwrap().insert(key, (Instant::now(), found.clone(), "прямой"));
        }
        Ok((found, "прямой"))
    }
}

// ---------- подключение ----------

pub fn tune(s: &TcpStream, keepalive: bool) {
    let _ = s.set_nodelay(true);
    if keepalive {
        // мобильный NAT и смена состояния радио рвут «тихие» соединения — шлём keepalive чаще
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(20))
            .with_interval(Duration::from_secs(10));
        let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
    }
}

/// Пробует адреса по порядку, но не ждёт зависший: следующий стартует через `stagger`
/// или сразу после ошибки. Побеждает первый установивший соединение.
pub async fn connect_any(
    addrs: &[SocketAddr],
    stagger: Duration,
    total: Duration,
    keepalive: bool,
) -> io::Result<TcpStream> {
    let deadline = Instant::now() + total;
    let mut queue: VecDeque<SocketAddr> = addrs.iter().copied().collect();
    let mut set: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut next_start = Instant::now();
    let mut last_err: Option<io::Error> = None;
    loop {
        if set.is_empty() && queue.is_empty() {
            return Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "нет адресов")));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"));
        }
        if !queue.is_empty() && now >= next_start {
            let a = queue.pop_front().unwrap();
            set.spawn(async move { connect_marked(a).await });
            next_start = now + stagger;
            continue;
        }
        let wake = if queue.is_empty() { deadline } else { next_start.min(deadline) };
        tokio::select! {
            r = set.join_next(), if !set.is_empty() => match r {
                Some(Ok(Ok(s))) => {
                    tune(&s, keepalive);
                    return Ok(s);
                }
                Some(Ok(Err(e))) => {
                    last_err = Some(e);
                    next_start = Instant::now();
                }
                _ => {}
            },
            _ = sleep_until(TInstant::from_std(wake)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// SOCKS5-прокси, который вместо подключения к назначению сам отвечает как DNS-сервер по TCP.
    /// `nx`: отвечать «имени нет» (NXDOMAIN) вместо адреса 203.0.113.7.
    async fn dns_over_socks(nx: bool) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    s.read_exact(&mut g).await.unwrap();
                    let mut methods = vec![0u8; g[1] as usize];
                    s.read_exact(&mut methods).await.unwrap();
                    s.write_all(&[5, 0]).await.unwrap();
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    let skip = match h[3] {
                        1 => 4 + 2,
                        3 => {
                            let mut n = [0u8; 1];
                            s.read_exact(&mut n).await.unwrap();
                            n[0] as usize + 2
                        }
                        _ => 16 + 2,
                    };
                    let mut rest = vec![0u8; skip];
                    s.read_exact(&mut rest).await.unwrap();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    let mut l2 = [0u8; 2];
                    s.read_exact(&mut l2).await.unwrap();
                    let mut q = vec![0u8; u16::from_be_bytes(l2) as usize];
                    s.read_exact(&mut q).await.unwrap();
                    let qtype = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
                    let answer = !nx && qtype == 1;
                    let mut r = vec![q[0], q[1], 0x81, if nx { 0x83 } else { 0x80 }, 0, 1, 0, if answer { 1 } else { 0 }, 0, 0, 0, 0];
                    r.extend(&q[12..]);
                    if answer {
                        r.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
                    }
                    let mut m = (r.len() as u16).to_be_bytes().to_vec();
                    m.extend(r);
                    s.write_all(&m).await.unwrap();
                });
            }
        });
        addr
    }

    fn tunnel_to(proxy: SocketAddr) -> Tunnel {
        Tunnel { proxy: proxy.to_string(), auth: None, servers: vec!["8.8.8.8:53".parse().unwrap()] }
    }

    #[tokio::test]
    async fn names_are_resolved_through_the_tunnel() {
        let proxy = dns_over_socks(false).await;
        let r = Resolver::new(vec![], false).with_tunnel(tunnel_to(proxy));
        let (v, src) = r.lookup_src("blocked.example", false).await.unwrap();
        assert_eq!(v, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(src, "туннель");
        let (_, src2) = r.lookup_src("blocked.example", false).await.unwrap();
        assert_eq!(src2, "туннель (кэш)");
    }

    #[tokio::test]
    async fn no_such_name_in_the_tunnel_does_not_fall_back_to_the_direct_path() {
        // «localhost» напрямую разрешился бы в 127.0.0.1: пустой ответ туннеля прямой путь не отменяет
        let proxy = dns_over_socks(true).await;
        let r = Resolver::new(vec![], false).with_tunnel(tunnel_to(proxy));
        let (v, src) = r.lookup_src("localhost", false).await.unwrap();
        assert!(v.is_empty());
        assert_eq!(src, "туннель");
    }

    #[tokio::test]
    async fn dead_tunnel_falls_back_to_the_direct_path() {
        let t = Tunnel { proxy: "127.0.0.1:1".into(), auth: None, servers: vec!["8.8.8.8:53".parse().unwrap()] };
        let r = Resolver::new(vec![], false).with_tunnel(t);
        let (v, src) = r.lookup_src("localhost", false).await.unwrap();
        assert!(!v.is_empty());
        assert_eq!(src, "прямой");
    }

    #[tokio::test]
    async fn old_tunnel_answer_is_served_at_once_and_refreshed_in_background() {
        let r = Resolver::new(vec![], true).with_tunnel(tunnel_to(dns_over_socks(false).await));
        let old: IpAddr = "203.0.113.9".parse().unwrap();
        let at = Instant::now().checked_sub(FRESH + Duration::from_secs(1)).unwrap();
        r.cache.lock().unwrap().insert("blocked.example".into(), (at, vec![old], "туннель"));
        let (v, src) = r.lookup_src("blocked.example", false).await.unwrap();
        assert_eq!((v, src), (vec![old], "туннель (кэш)"));
        for _ in 0..200 {
            if r.cache.lock().unwrap()["blocked.example"].1 != vec![old] {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the old answer was not refreshed");
    }

    #[test]
    fn resolv_conf_parse() {
        let v = parse_resolv_conf("# c\nsearch lan\nnameserver 127.0.0.1\nnameserver  ::1 # x\nnameserver bad\noptions x\n");
        assert_eq!(v, vec!["127.0.0.1:53".parse::<SocketAddr>().unwrap(), "[::1]:53".parse().unwrap()]);
        assert!(parse_resolv_conf("").is_empty());
    }

    #[test]
    fn bogons() {
        for s in ["127.0.0.1", "10.1.2.3", "192.168.0.9", "100.64.1.1", "0.0.0.0", "169.254.1.1", "fd00::1", "::1"] {
            assert!(is_bogon(s.parse().unwrap()), "{s}");
        }
        for s in ["142.250.74.46", "8.8.8.8", "2a00:1450:4001::200e"] {
            assert!(!is_bogon(s.parse().unwrap()), "{s}");
        }
    }

    #[test]
    fn clean_puts_v4_first_and_drops_bogons() {
        let r = Resolver::new(vec![], false);
        let v = r.clean(
            vec!["2a00::1".parse().unwrap(), "10.0.0.1".parse().unwrap(), "1.2.3.4".parse().unwrap(), "1.2.3.4".parse().unwrap()],
            true,
        );
        assert_eq!(v, vec!["1.2.3.4".parse::<IpAddr>().unwrap(), "2a00::1".parse().unwrap()]);
        let r4 = Resolver::new(vec![], true);
        assert_eq!(r4.clean(vec!["2a00::1".parse().unwrap(), "1.2.3.4".parse().unwrap()], false).len(), 1);
        // только подставные адреса — отдаём как есть (лучше честная ошибка подключения, чем пустота)
        assert_eq!(r.clean(vec!["10.0.0.1".parse().unwrap()], true).len(), 1);
    }

    #[test]
    fn query_and_response_parse() {
        let q = build_query(7, "rr1---sn-ab.googlevideo.com", 1).unwrap();
        assert_eq!(&q[..2], &[0, 7]);
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        r.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        r.extend([0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]); // CNAME пропускается
        assert_eq!(parse_response(7, 1, &r), Some(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]));
        assert_eq!(parse_response(8, 1, &r), None);
    }

    #[tokio::test]
    async fn udp_dns_roundtrip() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            let mut r = buf[..n].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 1;
            r.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            srv.send_to(&r, peer).await.unwrap();
        });
        let v = dns_udp(addr, "www.youtube.com", false, Duration::from_millis(800)).await.unwrap();
        assert_eq!(v, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[tokio::test]
    async fn connect_any_does_not_wait_for_a_dead_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = l.local_addr().unwrap();
        let dead: SocketAddr = "192.0.2.1:9".parse().unwrap(); // TEST-NET-1: не отвечает
        let t0 = Instant::now();
        let s = connect_any(&[dead, good], Duration::from_millis(100), Duration::from_secs(5), false).await.unwrap();
        assert_eq!(s.peer_addr().unwrap(), good);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}
