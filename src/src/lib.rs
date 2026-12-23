//! ytdpi — движок обхода DPI для TLS: локальный HTTP(CONNECT)-прокси.
//!
//! Для доменов из списка (по умолчанию YouTube) он берёт первый пакет TLS
//! (ClientHello), переупаковывает его по одной из «стратегий» (дробление на
//! TLS-записи, TCP-разрез, смена регистра SNI и их сочетания) и проверяет,
//! ответил ли сервер настоящим ServerHello. Если нет — пробует следующую
//! стратегию. Сработавшая запоминается (в памяти и, если задан файл, на диске)
//! и в следующий раз пробуется первой. Остальные домены идут напрямую.
//!
//! Режим `--mobile` рассчитан на мобильные сети: IPv4 вперёд и параллельное
//! подключение, свой DNS-клиент, стратегии запускаются внахлёст (не ждут
//! таймаута предыдущей), увеличены тайм-ауты, включён TCP keepalive.
//!
//! Режим роутера (`--sni`) быстрее сдаётся: если для узла не нашлось рабочей
//! стратегии, его IP на время (`--dead-ttl-s`) запоминается как «глухой», а
//! соединение уходит через запасной SOCKS5-прокси (`--fallback`, обычно локальный
//! вход Xray, ведущий в туннель). Повторные соединения к глухому узлу сразу идут
//! в запасной путь, без перебора стратегий.
//!
//! Стратегии `case*` (смена регистра SNI) в автоподборе не участвуют: сервер на них отвечает, но
//! настоящий TLS-клиент уже не сводит хеш рукопожатия (ошибка bad record mac). Включаются только
//! явно: `--strategy case` или `--allow-case`.
//!
//! Не делает: fake-пакеты с малым TTL, disorder, QUIC — для них нужен сырой
//! доступ к пакетам (WinDivert).

pub mod diag;
pub mod net;

use net::{connect_any, set_sock_mark, Resolver};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering as AtomicOrdering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, sleep_until, timeout, Instant as TInstant},
};

pub const DEFAULT_HOSTS: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "yt3.googleusercontent.com",
];

pub(crate) const E_TIMEOUT: &str = "таймаут";
pub(crate) const E_RESET: &str = "соединение сброшено";
pub(crate) const E_CLOSED: &str = "соединение закрыто сервером";
pub(crate) const E_WRITE: &str = "ошибка записи";

const CONNECT_STAGGER: Duration = Duration::from_millis(250);

type LogSink = Arc<dyn Fn(&str) + Send + Sync>;
static LOG_SINK: Mutex<Option<LogSink>> = Mutex::new(None);

/// Куда писать строки лога вместо stderr (нужно там, где stderr никто не видит, например в приложении на Android).
/// Строки пишутся только при `verbose`. `None` возвращает вывод в stderr.
pub fn set_log_sink(sink: Option<LogSink>) {
    *LOG_SINK.lock().unwrap() = sink;
}

/// Соединение короче этого срока «зависшим» не считается: клиент мог просто закрыть его сам.
const STALL_AFTER: Duration = if cfg!(test) { Duration::from_millis(300) } else { Duration::from_secs(3) };
/// Сколько байт клиент должен отправить после ответа сервера, чтобы считать, что он закончил рукопожатие
/// (CCS + Finished: от 64 байт у TLS 1.3, около 90 у TLS 1.2; зашифрованный alert с CCS не дотягивает).
const HANDSHAKE_SENT: usize = 40;
/// Столько отправлено, если после рукопожатия клиент отправил ещё и запрос (Finished занимает до 80 байт).
const REQUEST_SENT: usize = 160;
/// Сколько раз подряд стратегия должна зависнуть, чтобы перестать быть первой.
const STALL_STRIKES: u32 = 2;
/// Сколько различных стратегий должно зависнуть, чтобы узел уходил в запасной путь (но не больше, чем есть).
const STALL_STRATEGIES: usize = 4;
/// Сколько помним зависания.
const STALL_TTL: Duration = Duration::from_secs(600);

/// Заморозка соединения после ~16-20 КБ от сервера («tcp 16-20»): сервер отдал столько, потом пакеты перестали
/// приходить, а ответ остался оборванным посреди TLS-записи. Нарезка внутри соединения её не лечит, помогает
/// только другой путь. Нижняя и верхняя границы объёма, который сервер успел отдать за соединение:
const FREEZE_MIN: usize = 4 * 1024;
/// Если с IP хоть раз пришло больше этого за одно соединение, заморозки на нём нет.
const FREEZE_MAX: usize = 64 * 1024;
/// Сколько сервер должен молчать до конца соединения, чтобы считать это заморозкой.
const FREEZE_IDLE: Duration = if cfg!(test) { Duration::from_millis(400) } else { Duration::from_secs(5) };
/// Сколько таких соединений на один IP нужно, чтобы пометить его.
const FREEZE_STRIKES: u32 = 2;
/// Как долго помним такие соединения.
const FREEZE_WINDOW: Duration = Duration::from_secs(600);

// ---------- стратегии ----------

/// Позиция в payload TLS-записи (то есть в ClientHello без 5-байтного заголовка записи).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pos {
    /// абсолютный индекс
    Abs(usize),
    /// начало имени сервера (SNI) плюс смещение
    Sni(isize),
    /// середина имени сервера
    SniMid,
    /// конец имени сервера плюс смещение
    SniEnd(isize),
}

#[derive(Clone, Copy, Debug)]
pub struct Strategy {
    pub name: &'static str,
    /// где разрезать ClientHello на отдельные TLS-записи
    pub cuts: &'static [Pos],
    /// где разрезать итоговый поток на отдельные TCP-сегменты
    pub splits: &'static [Pos],
    /// чередовать регистр букв в SNI (серверы сравнивают имя без учёта регистра)
    pub case: bool,
}

const fn s(name: &'static str, cuts: &'static [Pos], splits: &'static [Pos]) -> Strategy {
    Strategy { name, cuts, splits, case: false }
}
const fn sc(name: &'static str, cuts: &'static [Pos], splits: &'static [Pos]) -> Strategy {
    Strategy { name, cuts, splits, case: true }
}

/// Порядок = порядок перебора: от самых дешёвых и проверенных к более экзотическим.
/// Последняя, «none», отправляет пакет как есть (на случай, если DPI нет вовсе
/// или он ломается именно от дробления).
pub const STRATEGIES: &[Strategy] = &[
    s("tlsrec-sni-mid", &[Pos::SniMid], &[]),
    s("tlsrec-sni+1", &[Pos::Sni(1)], &[]),
    s("tlsrec-1", &[Pos::Abs(1)], &[]),
    s("tlsrec-3cuts", &[Pos::Abs(1), Pos::Sni(1), Pos::SniMid], &[]),
    s("tlsrec-sni-mid+split", &[Pos::SniMid], &[Pos::Sni(1)]),
    s("tlsrec-1+split", &[Pos::Abs(1)], &[Pos::Sni(1)]),
    s("split-sni+1", &[], &[Pos::Sni(1)]),
    s("split-1", &[], &[Pos::Abs(1)]),
    s("split-3way", &[], &[Pos::Abs(1), Pos::Sni(1), Pos::SniMid]),
    // для DPI, который собирает поток и записи: много мелких кусков и/или другой регистр
    s("split-sni-mid", &[], &[Pos::SniMid]),
    s("tlsrec-sni-mid+split-mid", &[Pos::SniMid], &[Pos::SniMid]),
    s(
        "tlsrec-tiny",
        &[Pos::Abs(1), Pos::Sni(1), Pos::Sni(2), Pos::Sni(3), Pos::SniMid, Pos::SniEnd(-1)],
        &[],
    ),
    s("split-tiny", &[], &[Pos::Abs(1), Pos::Sni(1), Pos::Sni(2), Pos::SniMid, Pos::SniEnd(-1)]),
    sc("case+tlsrec-sni-mid", &[Pos::SniMid], &[]),
    sc("case+split-sni+1", &[], &[Pos::Sni(1)]),
    sc("case", &[], &[]),
    s("none", &[], &[]),
];

#[derive(Clone, Copy, Debug, PartialEq)]
struct SniInfo {
    /// индекс начала имени хоста внутри payload записи
    start: usize,
    len: usize,
}

fn be16(p: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize)
}

/// Ищет SNI в TLS-записи с ClientHello (rec включает 5-байтный заголовок записи).
fn parse_sni(rec: &[u8]) -> Option<SniInfo> {
    if rec.len() < 5 || rec[0] != 0x16 {
        return None;
    }
    let p = &rec[5..];
    if p.len() < 4 || p[0] != 0x01 {
        return None;
    }
    let mut i = 4 + 2 + 32; // заголовок handshake, версия, random
    let sid = *p.get(i)? as usize;
    i += 1 + sid;
    i += 2 + be16(p, i)?; // cipher suites
    i += 1 + *p.get(i)? as usize; // compression methods
    let ext_len = be16(p, i)?;
    i += 2;
    let end = (i + ext_len).min(p.len());
    while i + 4 <= end {
        let t = be16(p, i)?;
        let l = be16(p, i + 2)?;
        i += 4;
        if t == 0 {
            // server_name_list: len(2) | type(1) | name_len(2) | name
            let nl = be16(p, i + 3)?;
            let start = i + 5;
            return (start + nl <= p.len()).then_some(SniInfo { start, len: nl });
        }
        i += l;
    }
    None
}

fn resolve(p: Pos, sni: Option<SniInfo>, payload_len: usize) -> Option<usize> {
    let v: isize = match p {
        Pos::Abs(n) => n as isize,
        Pos::Sni(d) => sni?.start as isize + d,
        Pos::SniMid => {
            let s = sni?;
            (s.start + s.len / 2) as isize
        }
        Pos::SniEnd(d) => {
            let s = sni?;
            (s.start + s.len) as isize + d
        }
    };
    (v > 0 && (v as usize) < payload_len).then_some(v as usize)
}

fn record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.push(0x16);
    v.extend_from_slice(&version);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Где в итоговом потоке окажется байт payload[p], если запись разрезана по `cuts`.
fn wire_pos(p: usize, cuts: &[usize]) -> usize {
    p + 5 * (1 + cuts.iter().filter(|&&c| c <= p).count())
}

/// wWw.yOuTuBe.cOm: меняет только регистр, длина и позиции не меняются.
fn mix_case(name: &mut [u8]) {
    for (i, b) in name.iter_mut().enumerate() {
        if b.is_ascii_alphabetic() {
            *b = if i % 2 == 1 { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() };
        }
    }
}

/// Превращает ClientHello (целая TLS-запись) в список TCP-сегментов для отправки по очереди.
pub fn build_segments(hello: &[u8], st: &Strategy) -> Vec<Vec<u8>> {
    let sni = parse_sni(hello);
    let mut cased;
    let hello = if st.case {
        cased = hello.to_vec();
        if let Some(s) = sni {
            mix_case(&mut cased[5 + s.start..5 + s.start + s.len]);
        }
        &cased[..]
    } else {
        hello
    };
    let payload = &hello[5..];

    let mut cuts: Vec<usize> = st
        .cuts
        .iter()
        .filter_map(|&p| resolve(p, sni, payload.len()))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();

    let wire = if cuts.is_empty() {
        hello.to_vec()
    } else {
        let version = [hello[1], hello[2]];
        let mut out = Vec::with_capacity(payload.len() + 5 * (cuts.len() + 1));
        let mut prev = 0;
        for &c in cuts.iter().chain(std::iter::once(&payload.len())) {
            out.extend(record(version, &payload[prev..c]));
            prev = c;
        }
        out
    };

    let mut splits: Vec<usize> = st
        .splits
        .iter()
        .filter_map(|&p| resolve(p, sni, payload.len()))
        .map(|p| wire_pos(p, &cuts))
        .filter(|&w| w > 0 && w < wire.len())
        .collect();
    splits.sort_unstable();
    splits.dedup();

    let mut segs = Vec::with_capacity(splits.len() + 1);
    let mut prev = 0;
    for &s in &splits {
        segs.push(wire[prev..s].to_vec());
        prev = s;
    }
    segs.push(wire[prev..].to_vec());
    segs
}

/// Правдоподобный ClientHello (TLS 1.3, x25519) для диагностики: настоящий сервер
/// на него отвечает ServerHello, так что видно, пропускает ли сеть рукопожатие с таким SNI.
pub fn synthetic_hello(host: &str) -> Vec<u8> {
    fn rnd(n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend(net::rand64().to_be_bytes());
        }
        v.truncate(n);
        v
    }
    fn ext(t: u16, body: &[u8]) -> Vec<u8> {
        let mut e = t.to_be_bytes().to_vec();
        e.extend((body.len() as u16).to_be_bytes());
        e.extend(body);
        e
    }
    let name = host.as_bytes();
    let mut sn = vec![0u8];
    sn.extend((name.len() as u16).to_be_bytes());
    sn.extend(name);
    let mut sni = (sn.len() as u16).to_be_bytes().to_vec();
    sni.extend(sn);

    let mut ks = vec![0, 36, 0, 0x1d, 0, 32];
    ks.extend(rnd(32));

    let mut exts = vec![];
    exts.extend(ext(0, &sni));
    exts.extend(ext(23, &[]));
    exts.extend(ext(65281, &[0]));
    exts.extend(ext(10, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]));
    exts.extend(ext(11, &[1, 0]));
    exts.extend(ext(35, &[]));
    exts.extend(ext(16, &[0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']));
    exts.extend(ext(13, &[0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1]));
    exts.extend(ext(43, &[4, 3, 4, 3, 3]));
    exts.extend(ext(45, &[1, 1]));
    exts.extend(ext(51, &ks));

    let mut body = vec![3, 3];
    body.extend(rnd(32));
    body.push(32);
    body.extend(rnd(32));
    body.extend([0, 18, 0x13, 1, 0x13, 2, 0x13, 3, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8]);
    body.extend([1, 0]);
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);

    let mut hs = vec![1, 0];
    hs.extend((body.len() as u16).to_be_bytes());
    hs.extend(body);
    record([3, 1], &hs)
}

// ---------- настройки ----------

const P_PROBE: u32 = 1;
const P_BUDGET: u32 = 2;
const P_HEDGE: u32 = 4;
const P_DNS: u32 = 8;
const P_DEAD: u32 = 16;
const P_CONNECT: u32 = 32;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: String,
    pub hosts: Vec<String>,
    pub all: bool,
    pub ports: Vec<u16>,
    /// пауза между TCP-сегментами (для стратегий с TCP-разрезом)
    pub delay: Duration,
    /// сколько ждём ответ сервера, прежде чем считать стратегию неудачной
    pub probe: Duration,
    /// общий бюджет времени на запуск стратегий для одного соединения
    pub budget: Duration,
    /// если не ноль — следующая стратегия стартует через столько, не дожидаясь таймаута предыдущей
    pub hedge: Duration,
    /// если задано — только эта стратегия, без перебора
    pub strategy: Option<String>,
    /// файл, где хранится сработавшая стратегия для каждого домена
    pub state_file: Option<PathBuf>,
    /// профиль для мобильных сетей (см. `finalize`)
    pub mobile: bool,
    /// свои DNS-серверы (ip или ip:порт); пусто — системный DNS
    pub dns: Vec<String>,
    pub ipv4_only: bool,
    /// Разрешать имена через туннель запасного пути (нужен `--fallback`): провайдер не подменит ответ DNS
    pub dns_tunnel: bool,
    pub keepalive: bool,
    /// режим роутера: если в CONNECT пришёл IP (Xray без подмены адреса на имя), домен берём
    /// из SNI в ClientHello и обходим DPI, только если он из списка
    pub sni_match: bool,
    /// SO_MARK для исходящих соединений (0 — без метки)
    pub mark: u32,
    pub verbose: bool,
    /// запасной SOCKS5-прокси (ip:порт), через который идёт трафик, если обход не сработал
    pub fallback: Option<String>,
    /// логин и пароль запасного SOCKS5-прокси (RFC 1929); без них вход идёт без пароля
    pub fallback_auth: Option<(String, String)>,
    /// `логин:пароль` для входа в сам прокси: клиент обязан прислать `Proxy-Authorization: Basic …`, иначе 407.
    /// Нужен там, где к локальному порту могут подключиться чужие приложения (Android)
    pub proxy_auth: Option<String>,
    /// разрешить стратегии `case*` при автоподборе (по умолчанию нет: они меняют регистр SNI,
    /// и настоящий TLS-клиент после этого не может завершить рукопожатие — bad record mac)
    pub allow_case: bool,
    /// сколько помнить, что у IP не работает ни одна стратегия
    pub dead_ttl: Duration,
    /// верхняя граница срока метки при повторных неудачах (срок растёт вдвое с каждой неудачей подряд)
    pub dead_max: Duration,
    /// где хранить «глухие» узлы между перезапусками
    pub dead_file: Option<PathBuf>,
    /// сколько ждать установки TCP-соединения до узла (потом запасной путь или 502)
    pub connect_timeout: Duration,
    /// какие настройки заданы явно (профиль их не трогает)
    set: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "127.0.0.1:18080".into(),
            hosts: DEFAULT_HOSTS.iter().map(|s| s.to_string()).collect(),
            all: false,
            ports: vec![443],
            delay: Duration::from_millis(10),
            probe: Duration::from_millis(1500),
            budget: Duration::from_secs(12),
            hedge: Duration::ZERO,
            strategy: None,
            state_file: None,
            mobile: false,
            dns: vec![],
            dns_tunnel: false,
            ipv4_only: false,
            keepalive: false,
            sni_match: false,
            mark: 0,
            verbose: false,
            fallback: None,
            fallback_auth: None,
            proxy_auth: None,
            allow_case: false,
            dead_ttl: Duration::from_secs(600),
            dead_max: Duration::from_secs(21600),
            dead_file: None,
            connect_timeout: Duration::from_secs(10),
            set: 0,
        }
    }
}

impl Config {
    /// Применяет профиль `--mobile` (или профиль роутера для `--sni`) к тем настройкам,
    /// которые не заданы явно.
    pub fn finalize(&mut self) {
        if !self.mobile {
            if self.sni_match {
                // роутер: плеер сдаётся через несколько секунд, поэтому не перебираем всё
                // подряд, а запускаем стратегии внахлёст и быстро переходим к запасному пути
                let fast = self.fallback.is_some();
                if self.set & P_PROBE == 0 {
                    self.probe = Duration::from_millis(1000);
                }
                if self.set & P_HEDGE == 0 {
                    self.hedge = Duration::from_millis(if fast { 200 } else { 250 });
                }
                if self.set & P_BUDGET == 0 {
                    self.budget = Duration::from_millis(if fast { 2000 } else { 4000 });
                }
                // узел, на котором SYN молча теряется (блокировка по IP), не должен держать клиента 10 секунд
                if fast && self.set & P_CONNECT == 0 {
                    self.connect_timeout = Duration::from_secs(4);
                }
            }
            return;
        }
        if self.set & P_PROBE == 0 {
            self.probe = Duration::from_millis(3000);
        }
        if self.set & P_BUDGET == 0 {
            self.budget = Duration::from_secs(30);
        }
        if self.set & P_HEDGE == 0 {
            self.hedge = Duration::from_millis(700);
        }
        if self.set & P_DNS == 0 {
            self.dns = vec!["8.8.8.8".into(), "1.1.1.1".into()];
        }
        self.keepalive = true;
    }
}

/// Разбирает один общий флаг движка. Ok(true) — флаг распознан, Ok(false) — чужой.
pub fn apply_flag(
    cfg: &mut Config,
    flag: &str,
    args: &mut impl Iterator<Item = String>,
) -> Result<bool, String> {
    let mut val = |name: &str| args.next().ok_or_else(|| format!("{name}: нужно значение"));
    fn list(s: String) -> Vec<String> {
        s.split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .collect()
    }
    fn ms(flag: &str, s: String) -> Result<Duration, String> {
        s.parse().map(Duration::from_millis).map_err(|e| format!("{flag}: {e}"))
    }
    match flag {
        "--listen" => cfg.listen = val(flag)?,
        "--hosts" => cfg.hosts = list(val(flag)?),
        "--add-hosts" => cfg.hosts.extend(list(val(flag)?)),
        "--all" => cfg.all = true,
        "--ports" => {
            cfg.ports = val(flag)?
                .split(',')
                .filter_map(|x| x.trim().parse().ok())
                .collect()
        }
        "--delay-ms" => cfg.delay = ms(flag, val(flag)?)?,
        "--probe-ms" => {
            cfg.probe = ms(flag, val(flag)?)?;
            cfg.set |= P_PROBE;
        }
        "--budget-ms" => {
            cfg.budget = ms(flag, val(flag)?)?;
            cfg.set |= P_BUDGET;
        }
        "--hedge-ms" => {
            cfg.hedge = ms(flag, val(flag)?)?;
            cfg.set |= P_HEDGE;
        }
        "--dns" => {
            cfg.dns = list(val(flag)?).into_iter().filter(|x| x != "system").collect();
            cfg.set |= P_DNS;
        }
        "--mobile" => cfg.mobile = true,
        "--ipv4-only" => cfg.ipv4_only = true,
        "--dns-tunnel" => cfg.dns_tunnel = true,
        "--keepalive" => cfg.keepalive = true,
        "--sni" => cfg.sni_match = true,
        "--mark" => cfg.mark = val(flag)?.parse().map_err(|e| format!("{flag}: {e}"))?,
        "--fallback" => cfg.fallback = Some(val(flag)?),
        "--fallback-auth" => cfg.fallback_auth = Some(split_auth(&val(flag)?).map_err(|e| format!("{flag}: {e}"))?),
        "--proxy-auth" => {
            let v = val(flag)?;
            split_auth(&v).map_err(|e| format!("{flag}: {e}"))?;
            cfg.proxy_auth = Some(v);
        }
        "--allow-case" => cfg.allow_case = true,
        "--connect-ms" => {
            let n: u64 = val(flag)?.parse().map_err(|e| format!("{flag}: {e}"))?;
            cfg.connect_timeout = Duration::from_millis(n);
            cfg.set |= P_CONNECT;
        }
        "--dead-ttl-s" => {
            let n: u64 = val(flag)?.parse().map_err(|e| format!("{flag}: {e}"))?;
            cfg.dead_ttl = Duration::from_secs(n);
            cfg.set |= P_DEAD;
        }
        "--dead-max-s" => {
            let n: u64 = val(flag)?.parse().map_err(|e| format!("{flag}: {e}"))?;
            cfg.dead_max = Duration::from_secs(n);
        }
        "--dead-file" => cfg.dead_file = Some(PathBuf::from(val(flag)?)),
        "--strategy" => cfg.strategy = Some(val(flag)?),
        "--state" => cfg.state_file = Some(PathBuf::from(val(flag)?)),
        "-v" => cfg.verbose = true,
        _ => return Ok(false),
    }
    Ok(true)
}

// ---------- общее состояние ----------

#[derive(Default, Clone)]
struct KeyState {
    winner: Option<usize>,
    fails: u32,
    /// стратегии, после которых рукопожатие не доходило до конца или сервер замолкал: (сколько раз, когда в последний)
    stalls: HashMap<usize, (u32, Instant)>,
}

impl KeyState {
    fn is_stalled(&self, idx: usize) -> bool {
        self.stalls.get(&idx).is_some_and(|(n, at)| *n >= STALL_STRIKES && at.elapsed() < STALL_TTL)
    }
}

/// Почему IP помечен глухим: TCP не устанавливается (connect не проходит) или TCP есть, а рукопожатие
/// не проходит ни с одной стратегией.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Dead {
    Tcp,
    Hello,
    /// соединение замораживается после ~16-20 КБ от сервера
    Freeze,
}

/// Запись о «глухом» IP: до какого момента помним и сколько неудач подряд (от этого растёт срок).
#[derive(Clone, Copy, Debug)]
struct DeadEntry {
    until: Instant,
    kind: Dead,
    streak: u32,
}

fn dead_kind_str(k: Dead) -> &'static str {
    match k {
        Dead::Tcp => "tcp",
        Dead::Hello => "hello",
        Dead::Freeze => "freeze",
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Читает «глухие» узлы из файла: устаревшие (старше верхней границы) отбрасываются, дальние сроки обрезаются.
fn load_dead(cfg: &Config) -> HashMap<IpAddr, DeadEntry> {
    let mut map = HashMap::new();
    let Some(p) = &cfg.dead_file else { return map };
    if cfg.dead_ttl.is_zero() {
        return map;
    }
    let Ok(txt) = std::fs::read_to_string(p) else { return map };
    let cap = cfg.dead_max.max(cfg.dead_ttl);
    let (now_i, now_u) = (Instant::now(), unix_now());
    for line in txt.lines() {
        let mut it = line.split_whitespace();
        let (Some(ip), Some(kind), Some(streak), Some(until_u)) = (it.next(), it.next(), it.next(), it.next()) else {
            continue;
        };
        let Ok(ip) = ip.parse::<IpAddr>() else { continue };
        let kind = match kind {
            "tcp" => Dead::Tcp,
            "hello" => Dead::Hello,
            "freeze" => Dead::Freeze,
            _ => continue,
        };
        let (Ok(streak), Ok(until_u)) = (streak.parse::<u32>(), until_u.parse::<u64>()) else { continue };
        let until = if until_u > now_u {
            // часы роутера могли сбиться (нет RTC до синхронизации): дальше верхней границы не верим
            now_i + Duration::from_secs((until_u - now_u).min(cap.as_secs()))
        } else {
            let age = now_u - until_u;
            if age >= cap.as_secs() {
                continue;
            }
            match now_i.checked_sub(Duration::from_secs(age)) {
                Some(i) => i,
                None => continue,
            }
        };
        map.insert(ip, DeadEntry { until, kind, streak });
    }
    map
}

struct Shared {
    cfg: Config,
    fixed: Option<usize>,
    state: Mutex<HashMap<String, KeyState>>,
    /// IP, для которых недавно не сработала ни одна стратегия (до какого момента помним)
    dead: Mutex<HashMap<IpAddr, DeadEntry>>,
    /// IP, соединения с которых оборвались заморозкой: (сколько раз, когда в последний)
    freezes: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    /// сколько чужих подключений к локальному порту (без пароля, без запроса) видели
    probes: AtomicU32,
    resolver: Resolver,
}

impl Shared {
    fn new(cfg: Config) -> io::Result<Self> {
        let mut cfg = cfg;
        cfg.finalize();
        set_sock_mark(cfg.mark);
        let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
        let fixed = match &cfg.strategy {
            Some(n) => Some(
                STRATEGIES
                    .iter()
                    .position(|s| s.name == n)
                    .ok_or_else(|| bad(format!("неизвестная стратегия: {n}")))?,
            ),
            None => None,
        };
        let mut servers = vec![];
        for d in &cfg.dns {
            let sa = if let Ok(sa) = d.parse::<SocketAddr>() {
                sa
            } else if let Ok(ip) = d.parse::<IpAddr>() {
                SocketAddr::new(ip, 53)
            } else {
                return Err(bad(format!("--dns: не адрес: {d}")));
            };
            servers.push(sa);
        }
        let mut map = HashMap::new();
        if let Some(p) = &cfg.state_file {
            if let Ok(txt) = std::fs::read_to_string(p) {
                for line in txt.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        if let Some(i) = STRATEGIES.iter().position(|s| s.name == v.trim()) {
                            if STRATEGIES[i].case && !cfg.allow_case {
                                continue; // такой «победитель» ломает TLS, подберём заново
                            }
                            map.insert(k.trim().to_string(), KeyState { winner: Some(i), ..Default::default() });
                        }
                    }
                }
            }
        }
        if servers.is_empty() && cfg.sni_match {
            // режим роутера: берём DNS из resolv.conf (локальный резолвер NDMS/dnsmasq)
            if let Ok(t) = std::fs::read_to_string("/etc/resolv.conf") {
                servers = net::parse_resolv_conf(&t);
            }
        }
        let mut resolver = Resolver::new(servers.clone(), cfg.ipv4_only);
        if cfg.dns_tunnel {
            let proxy = cfg.fallback.clone().ok_or_else(|| bad("--dns-tunnel требует --fallback".to_string()))?;
            // локальные резолверы (роутер, провайдер) снаружи туннеля недоступны: через него ходим только к публичным
            let mut public: Vec<SocketAddr> = servers.iter().copied().filter(|s| !net::is_bogon(s.ip())).collect();
            if public.is_empty() {
                public = vec![SocketAddr::from(([1, 1, 1, 1], 53)), SocketAddr::from(([8, 8, 8, 8], 53))];
            }
            resolver = resolver.with_tunnel(net::Tunnel { proxy, auth: cfg.fallback_auth.clone(), servers: public });
        }
        let dead = load_dead(&cfg);
        Ok(Shared { cfg, fixed, state: Mutex::new(map), dead: Mutex::new(dead), freezes: Mutex::new(HashMap::new()), probes: AtomicU32::new(0), resolver })
    }

    /// Верхняя граница срока метки.
    fn dead_cap(&self) -> Duration {
        self.cfg.dead_max.max(self.cfg.dead_ttl)
    }

    /// Помним ли мы, что до этого IP обход не работает, и почему.
    fn dead_kind(&self, ip: IpAddr) -> Option<Dead> {
        self.dead_kind_at(ip, Instant::now())
    }

    fn dead_kind_at(&self, ip: IpAddr, now: Instant) -> Option<Dead> {
        if self.cfg.dead_ttl.is_zero() {
            return None;
        }
        let d = self.dead.lock().unwrap();
        match d.get(&ip) {
            Some(e) if e.until > now => Some(e.kind),
            _ => None,
        }
    }

    fn is_dead(&self, ip: IpAddr) -> bool {
        self.dead_kind(ip).is_some()
    }

    fn mark_dead(&self, ip: IpAddr, kind: Dead) {
        self.mark_dead_at(ip, kind, Instant::now());
    }

    /// Помечает IP глухим. Срок растёт вдвое с каждой неудачей, случившейся уже ПОСЛЕ истечения прежнего
    /// срока (параллельные соединения, дошедшие до того же вывода в пределах срока, серию не удлиняют);
    /// серия забывается, если неудач не было дольше верхней границы. Возвращает (срок, номер в серии).
    fn mark_dead_at(&self, ip: IpAddr, kind: Dead, now: Instant) -> Option<(Duration, u32)> {
        if self.cfg.dead_ttl.is_zero() {
            return None;
        }
        let cap = self.dead_cap();
        let applied = {
            let mut d = self.dead.lock().unwrap();
            if d.len() >= 1024 {
                d.retain(|_, e| e.until + cap > now); // не даём таблице расти бесконечно
            }
            let streak = match d.get(&ip) {
                Some(e) if e.until > now => return None,
                Some(e) if e.until + cap > now => e.streak.saturating_add(1),
                _ => 1,
            };
            let mult = 1u32 << (streak - 1).min(20);
            let ttl = self.cfg.dead_ttl.checked_mul(mult).unwrap_or(cap).min(cap);
            d.insert(ip, DeadEntry { until: now + ttl, kind, streak });
            (ttl, streak)
        };
        self.log(|| format!("[dead] {ip} ({}) на {} с, неудач подряд: {}", dead_kind_str(kind), applied.0.as_secs(), applied.1));
        self.save_dead();
        Some(applied)
    }

    /// IP снова работает с обходом: забываем серию неудач.
    fn forgive(&self, ip: IpAddr) {
        if self.cfg.dead_ttl.is_zero() {
            return;
        }
        let had = {
            let mut d = self.dead.lock().unwrap();
            match d.get(&ip) {
                // обход «проходит», а данные замораживаются: рукопожатие этого не отменяет
                Some(e) if e.kind == Dead::Freeze => false,
                Some(_) => d.remove(&ip).is_some(),
                None => false,
            }
        };
        if had {
            self.save_dead();
        }
    }

    /// Подключение к локальному порту, не похожее на наше: без пароля, с чужим паролем или без запроса вовсе
    /// (сканирование портов). Пишем первые 20 и каждое сотое, чтобы скан не завалил журнал.
    fn log_probe(&self, peer: Option<SocketAddr>, what: &str) {
        let n = self.probes.fetch_add(1, AtomicOrdering::Relaxed) + 1;
        if n <= 20 || n % 100 == 0 {
            let who = peer.map_or_else(|| "?".to_string(), |p| p.to_string());
            self.log(|| format!("[auth] чужое подключение к локальному порту #{n} от {who}: {what}"));
        }
    }

    /// Соединение с этого IP оборвалось заморозкой. Два таких подряд (и ни одного, отдавшего больше `FREEZE_MAX`):
    /// IP помечается глухим, следующие соединения идут в запасной путь. Без запасного пути метку не ставим.
    fn record_freeze(&self, ip: IpAddr, got: usize) {
        let hits = {
            let mut m = self.freezes.lock().unwrap();
            if m.len() >= 1024 {
                m.retain(|_, (_, at)| at.elapsed() < FREEZE_WINDOW);
            }
            let e = m.entry(ip).or_insert((0, Instant::now()));
            if e.1.elapsed() >= FREEZE_WINDOW {
                e.0 = 0;
            }
            *e = (e.0 + 1, Instant::now());
            e.0
        };
        self.log(|| format!("[freeze] {ip}: сервер отдал {got} Б и замолчал посреди записи TLS ({hits} из {FREEZE_STRIKES})"));
        if hits >= FREEZE_STRIKES && self.cfg.fallback.is_some() {
            self.mark_dead(ip, Dead::Freeze);
        }
    }

    /// Соединение с этого IP отдало больше `FREEZE_MAX`: заморозки на нём нет, прежние подозрения снимаем.
    fn clear_freeze(&self, ip: IpAddr) {
        self.freezes.lock().unwrap().remove(&ip);
        if self.cfg.dead_ttl.is_zero() {
            return;
        }
        let had = {
            let mut d = self.dead.lock().unwrap();
            match d.get(&ip) {
                Some(e) if e.kind == Dead::Freeze => d.remove(&ip).is_some(),
                _ => false,
            }
        };
        if had {
            self.save_dead();
        }
    }

    /// TCP до IP снова устанавливается: забываем серию «TCP не проходит» (метку «рукопожатие» не трогаем).
    fn forgive_tcp(&self, ip: IpAddr) {
        if self.cfg.dead_ttl.is_zero() {
            return;
        }
        let removed = {
            let mut d = self.dead.lock().unwrap();
            match d.get(&ip) {
                Some(e) if e.kind == Dead::Tcp => {
                    d.remove(&ip);
                    true
                }
                _ => false,
            }
        };
        if removed {
            self.save_dead();
        }
    }

    fn save_dead(&self) {
        let Some(p) = &self.cfg.dead_file else { return };
        let cap = self.dead_cap();
        let (now_i, now_u) = (Instant::now(), unix_now());
        let mut lines: Vec<String> = {
            let d = self.dead.lock().unwrap();
            d.iter()
                .filter(|(_, e)| e.until + cap > now_i)
                .map(|(ip, e)| {
                    let until_u = if e.until > now_i {
                        now_u + (e.until - now_i).as_secs()
                    } else {
                        now_u.saturating_sub((now_i - e.until).as_secs())
                    };
                    format!("{ip} {} {} {until_u}", dead_kind_str(e.kind), e.streak)
                })
                .collect()
        };
        lines.sort();
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, lines.join("\n") + "\n").is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }

    fn log(&self, f: impl FnOnce() -> String) {
        if self.cfg.verbose {
            let m = f();
            let sink = LOG_SINK.lock().unwrap().clone();
            match sink {
                Some(sink) => sink(&m),
                None => eprintln!("{m}"),
            }
        }
    }

    /// Ключ, под которым запоминается стратегия; None — домен не из списка.
    fn key_for(&self, host: &str, port: u16) -> Option<String> {
        if !self.cfg.ports.contains(&port) {
            return None;
        }
        if self.cfg.all {
            return Some("*".into());
        }
        let h = host.to_ascii_lowercase();
        self.cfg
            .hosts
            .iter()
            .find(|d| h == **d || h.ends_with(&format!(".{d}")))
            .cloned()
    }

    /// В каком порядке пробовать стратегии: сначала победитель, потом остальные;
    /// недавно зависавшие (см. `record_stall`) уходят в конец.
    fn order(&self, key: &str) -> Vec<usize> {
        if let Some(i) = self.fixed {
            return vec![i];
        }
        let (w, stalled) = {
            let st = self.state.lock().unwrap();
            match st.get(key) {
                Some(e) => (e.winner, (0..STRATEGIES.len()).filter(|i| e.is_stalled(*i)).collect::<Vec<_>>()),
                None => (None, vec![]),
            }
        };
        let usable = |i: usize| self.cfg.allow_case || !STRATEGIES[i].case;
        let mut v = Vec::with_capacity(STRATEGIES.len());
        if let Some(w) = w.filter(|i| usable(*i) && !stalled.contains(i)) {
            v.push(w);
        }
        v.extend((0..STRATEGIES.len()).filter(|i| Some(*i) != w && usable(*i) && !stalled.contains(i)));
        v.extend(stalled.iter().copied().filter(|i| usable(*i)));
        v
    }

    /// Рукопожатие по этой стратегии не закончилось или сервер замолчал после него. Два раза подряд —
    /// стратегия перестаёт быть победителем и в переборе идёт последней: ServerHello пришёл, но дальше толку нет.
    fn record_stall(&self, key: &str, idx: usize) {
        if self.fixed.is_some() {
            return;
        }
        let dropped = {
            let mut st = self.state.lock().unwrap();
            let e = st.entry(key.to_string()).or_default();
            let c = e.stalls.entry(idx).or_insert((0, Instant::now()));
            if c.1.elapsed() >= STALL_TTL {
                c.0 = 0;
            }
            *c = (c.0 + 1, Instant::now());
            let strikes = c.0;
            if strikes >= STALL_STRIKES && e.winner == Some(idx) {
                e.winner = None;
                e.fails = 0;
                true
            } else {
                false
            }
        };
        if dropped {
            self.log(|| format!("[unlearn] {key}: {} зависает после ServerHello", STRATEGIES[idx].name));
            self.save();
        }
    }

    /// Соединение дошло до обмена данными в обе стороны: зависания этой стратегии забываем.
    fn record_alive(&self, key: &str, idx: usize) {
        if let Some(e) = self.state.lock().unwrap().get_mut(key) {
            e.stalls.remove(&idx);
        }
    }

    /// Зависали ли уже многие стратегии: тогда этому ключу лучше идти в запасной путь, а не перебирать дальше.
    fn all_stalled(&self, key: &str) -> bool {
        if self.fixed.is_some() {
            return false;
        }
        let usable = (0..STRATEGIES.len()).filter(|i| self.cfg.allow_case || !STRATEGIES[*i].case).count();
        let st = self.state.lock().unwrap();
        let n = st.get(key).map_or(0, |e| (0..STRATEGIES.len()).filter(|i| e.is_stalled(*i)).count());
        n >= STALL_STRATEGIES.min(usable)
    }

    fn record_win(&self, key: &str, idx: usize) {
        if self.fixed.is_some() {
            return;
        }
        let changed = {
            let mut st = self.state.lock().unwrap();
            let e = st.entry(key.to_string()).or_default();
            if e.is_stalled(idx) {
                // ответила, но после ответа зависала: победителем не назначаем
                return;
            }
            let c = e.winner != Some(idx);
            e.winner = Some(idx);
            e.fails = 0;
            c
        };
        if changed {
            self.log(|| format!("[learn] {key} = {}", STRATEGIES[idx].name));
            self.save();
        }
    }

    fn is_winner(&self, key: &str, idx: usize) -> bool {
        self.state.lock().unwrap().get(key).and_then(|s| s.winner) == Some(idx)
    }

    /// Две неудачи подряд у победителя — забываем его и подбираем заново.
    fn record_fail(&self, key: &str, idx: usize) {
        let mut st = self.state.lock().unwrap();
        if let Some(e) = st.get_mut(key) {
            if e.winner == Some(idx) {
                e.fails += 1;
                if e.fails >= 2 {
                    e.winner = None;
                    e.fails = 0;
                }
            }
        }
    }

    fn save(&self) {
        let Some(p) = &self.cfg.state_file else { return };
        let mut lines: Vec<String> = {
            let st = self.state.lock().unwrap();
            st.iter()
                .filter_map(|(k, s)| s.winner.map(|i| format!("{k}={}", STRATEGIES[i].name)))
                .collect()
        };
        lines.sort();
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, lines.join("\n") + "\n");
    }
}

// ---------- прокси ----------

async fn read_head(c: &mut TcpStream) -> io::Result<String> {
    // читаем побайтно до \r\n\r\n, чтобы не «съесть» лишнее
    let mut buf = Vec::with_capacity(256);
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 8192 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf.push(c.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// `логин:пароль` → (логин, пароль); обе части непустые и не длиннее 255 байт (предел RFC 1929).
fn split_auth(s: &str) -> Result<(String, String), String> {
    let (u, p) = s.split_once(':').ok_or("ожидается ЛОГИН:ПАРОЛЬ")?;
    if u.is_empty() || p.is_empty() || u.len() > 255 || p.len() > 255 {
        return Err("логин и пароль должны быть непустыми и не длиннее 255 байт".into());
    }
    Ok((u.to_string(), p.to_string()))
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Есть ли в заголовках запроса `Proxy-Authorization: Basic …` с нужным `логин:пароль`.
fn proxy_auth_ok(head: &str, expected: &str) -> bool {
    let want = base64(expected.as_bytes());
    head.lines().skip(1).any(|l| {
        let Some((name, value)) = l.split_once(':') else { return false };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            return false;
        }
        let v = value.trim();
        match v.split_once(' ') {
            Some((scheme, token)) => scheme.eq_ignore_ascii_case("basic") && ct_eq(token.trim().as_bytes(), want.as_bytes()),
            None => false,
        }
    })
}

fn parse_connect(head: &str) -> Option<(String, u16)> {
    let mut it = head.lines().next()?.split_whitespace();
    if it.next()? != "CONNECT" {
        return None;
    }
    let (h, p) = it.next()?.rsplit_once(':')?;
    Some((h.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().ok()?))
}

/// Подключается к `host:port` через SOCKS5-прокси (без пароля или по логину и паролю, RFC 1929).
/// Домен передаётся прокси как есть, и он сам его разрешает; возвращает соединение,
/// готовое к передаче данных.
pub(crate) async fn socks5_connect(proxy: &str, host: &str, port: u16, auth: Option<&(String, String)>) -> io::Result<TcpStream> {
    let bad = |m: String| io::Error::new(io::ErrorKind::Other, m);
    let work = async {
        let mut s = TcpStream::connect(proxy).await?;
        let _ = s.set_nodelay(true);
        match auth {
            None => {
                s.write_all(&[5, 1, 0]).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r != [5, 0] {
                    return Err(bad("SOCKS5: прокси не принял вход без пароля".into()));
                }
            }
            Some((user, pass)) => {
                s.write_all(&[5, 1, 2]).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r != [5, 2] {
                    return Err(bad("SOCKS5: прокси не принял вход по логину и паролю".into()));
                }
                let mut sub = vec![1, user.len() as u8];
                sub.extend(user.as_bytes());
                sub.push(pass.len() as u8);
                sub.extend(pass.as_bytes());
                s.write_all(&sub).await?;
                let mut a = [0u8; 2];
                s.read_exact(&mut a).await?;
                if a != [1, 0] {
                    return Err(bad("SOCKS5: прокси отклонил логин или пароль".into()));
                }
            }
        }
        let mut req = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                req.push(1);
                req.extend(a.octets());
            }
            Ok(IpAddr::V6(a)) => {
                req.push(4);
                req.extend(a.octets());
            }
            Err(_) => {
                if host.len() > 255 {
                    return Err(bad("SOCKS5: слишком длинное имя".into()));
                }
                req.push(3);
                req.push(host.len() as u8);
                req.extend(host.as_bytes());
            }
        }
        req.extend(port.to_be_bytes());
        s.write_all(&req).await?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await?;
        if h[0] != 5 || h[1] != 0 {
            return Err(bad(format!("SOCKS5: прокси отказал (код {})", h[1])));
        }
        let skip = match h[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => s.read_u8().await? as usize + 2,
            _ => return Err(bad("SOCKS5: непонятный ответ прокси".into())),
        };
        let mut sink = vec![0u8; skip];
        s.read_exact(&mut sink).await?;
        Ok(s)
    };
    match timeout(Duration::from_secs(8), work).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "SOCKS5: прокси не ответил")),
    }
}

/// Запасной путь до ClientHello: TCP до узла не установился (блокировка по IP) или узел уже помечен глухим.
/// Подключаемся к запасному прокси, отвечаем клиенту «200» и дальше прокладка: ClientHello, который клиент
/// пришлёт следом, уйдёт в туннель как есть. Err — запасной путь недоступен, клиенту ещё ничего не отправлено.
async fn tunnel_pass(
    client: &mut TcpStream,
    proxy: &str,
    auth: Option<&(String, String)>,
    host: &str,
    port: u16,
    on_ready: impl FnOnce(),
) -> io::Result<()> {
    let mut up = socks5_connect(proxy, host, port, auth).await?;
    on_ready();
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    let _ = copy_bidirectional(client, &mut up).await;
    Ok(())
}

/// Отдаёт соединение запасному пути: ClientHello уходит как есть (дробить незачем, он идёт в туннель),
/// дальше прокладка. Err — запасной путь недоступен, клиенту ещё ничего не отправлено.
async fn via_fallback(
    client: &mut TcpStream,
    proxy: &str,
    auth: Option<&(String, String)>,
    host: &str,
    port: u16,
    first: &[u8],
    on_ready: impl FnOnce(),
) -> io::Result<()> {
    let mut up = socks5_connect(proxy, host, port, auth).await?;
    up.write_all(first).await?;
    on_ready(); // пишем в лог до прокладки, а не после закрытия соединения
    let _ = copy_bidirectional(client, &mut up).await;
    Ok(())
}

/// Отправляет сегменты и ждёт первые байты ответа. Ok(байты) — сервер что-то ответил.
pub(crate) async fn send_and_probe(
    up: &mut TcpStream,
    segs: &[Vec<u8>],
    delay: Duration,
    probe: Duration,
) -> Result<Vec<u8>, &'static str> {
    for (i, s) in segs.iter().enumerate() {
        if i > 0 {
            sleep(delay).await;
        }
        up.write_all(s).await.map_err(|_| E_WRITE)?;
        up.flush().await.map_err(|_| E_WRITE)?;
    }
    let mut buf = vec![0u8; 16 * 1024];
    match timeout(probe, up.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            Ok(buf)
        }
        Ok(Ok(_)) => Err(E_CLOSED),
        Ok(Err(_)) => Err(E_RESET),
        Err(_) => Err(E_TIMEOUT),
    }
}

/// Одна попытка: (при необходимости) новое соединение, отправка по стратегии, ожидание ServerHello.
async fn attempt(
    up: Option<TcpStream>,
    addrs: &[SocketAddr],
    first: &[u8],
    st: &Strategy,
    delay: Duration,
    probe: Duration,
    keepalive: bool,
) -> Result<(TcpStream, Vec<u8>), &'static str> {
    let mut up = match up {
        Some(u) => u,
        None => connect_any(addrs, Duration::from_millis(300), Duration::from_secs(5), keepalive)
            .await
            .map_err(|_| "не удалось подключиться")?,
    };
    let segs = build_segments(first, st);
    let reply = send_and_probe(&mut up, &segs, delay, probe).await?;
    if reply[0] != 0x16 {
        return Err("в ответ пришёл не ServerHello");
    }
    Ok((up, reply))
}

struct Win {
    up: TcpStream,
    reply: Vec<u8>,
    idx: usize,
}

/// Следит за границами TLS-записей в потоке от сервера: оборвался ли поток посреди записи.
/// Содержимое не читается, смотрятся только пятибайтные заголовки.
#[derive(Default)]
struct Records {
    hdr: [u8; 5],
    have: usize,
    left: usize,
    bad: bool,
}

impl Records {
    fn feed(&mut self, mut b: &[u8]) {
        while !b.is_empty() && !self.bad {
            if self.left > 0 {
                let n = self.left.min(b.len());
                self.left -= n;
                b = &b[n..];
                continue;
            }
            let n = (5 - self.have).min(b.len());
            self.hdr[self.have..self.have + n].copy_from_slice(&b[..n]);
            self.have += n;
            b = &b[n..];
            if self.have == 5 {
                if !(0x14..=0x18).contains(&self.hdr[0]) || self.hdr[1] != 3 {
                    self.bad = true; // не TLS-запись: вывод делать нельзя
                    return;
                }
                self.left = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                self.have = 0;
            }
        }
    }

    /// Поток закончился, не дойдя до конца записи.
    fn mid_record(&self) -> bool {
        !self.bad && (self.left > 0 || self.have > 0)
    }
}

/// Обёртка над соединением с сервером: считает, что прошло после ответа сервера на ClientHello.
/// Всё, что идёт через неё, относится уже к рукопожатию и данным (ответ `reply` отдан клиенту отдельно).
struct Watch {
    inner: TcpStream,
    /// сколько байт клиент отправил серверу
    sent: usize,
    /// сколько байт сервер прислал клиенту
    recv: usize,
    /// когда сервер присылал в последний раз
    last_recv: Instant,
    /// границы TLS-записей в потоке от сервера (с самого ответа на ClientHello)
    rec: Records,
    /// сервер прислал что-то уже после того, как клиент завершил рукопожатие
    confirmed: bool,
}

impl Watch {
    fn new(inner: TcpStream, reply: &[u8]) -> Self {
        let mut rec = Records::default();
        rec.feed(reply);
        Watch { inner, sent: 0, recv: 0, last_recv: Instant::now(), rec, confirmed: false }
    }
}

impl AsyncRead for Watch {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.recv += buf.filled().len() - before;
            this.last_recv = Instant::now();
            this.rec.feed(&buf.filled()[before..]);
            if this.sent >= HANDSHAKE_SENT {
                this.confirmed = true;
            }
        }
        r
    }
}

impl AsyncWrite for Watch {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            this.sent += *n;
        }
        r
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Пересылка после победы стратегии. ServerHello ещё не значит, что обход работает: у части сетей данные
/// режутся уже после него. Поэтому по итогам соединения решаем, что было:
/// - клиент закончил рукопожатие, и сервер что-то прислал после этого — стратегия рабочая;
/// - клиент так и не отправил свою часть рукопожатия, а соединение прожило дольше `STALL_AFTER` — до клиента
///   не дошёл ответ сервера целиком;
/// - клиент отправил запрос, а сервер не прислал ни байта — зависание;
/// - остальное (в том числе короткие соединения) выводов не даёт.
#[allow(clippy::too_many_arguments)]
async fn relay_watched(
    sh: &Shared,
    key: &str,
    host: &str,
    port: u16,
    idx: usize,
    reply: &[u8],
    client: &mut TcpStream,
    up: TcpStream,
) {
    let ip = up.peer_addr().ok().map(|a| a.ip());
    let t0 = Instant::now();
    let mut w = Watch::new(up, reply);
    let _ = copy_bidirectional(client, &mut w).await;
    let name = STRATEGIES[idx].name;
    let got = reply.len() + w.recv;
    let idle = w.last_recv.elapsed();
    sh.log(|| {
        format!(
            "[end] {host}:{port} {name}: клиент отправил {} Б, сервер прислал {} Б ({} с ответом), {} мс, тишина {} мс, запись TLS {}, подтверждено: {}",
            w.sent,
            w.recv,
            got,
            t0.elapsed().as_millis(),
            idle.as_millis(),
            if w.rec.bad { "?" } else if w.rec.mid_record() { "оборвана" } else { "целая" },
            if w.confirmed { "да" } else { "нет" }
        )
    });
    // заморозка после ~16-20 КБ: данные пошли, потом сервер замолчал посреди записи, и так до конца соединения
    if let Some(ip) = ip {
        if got > FREEZE_MAX {
            sh.clear_freeze(ip);
        } else if w.confirmed && got >= FREEZE_MIN && w.rec.mid_record() && idle >= FREEZE_IDLE {
            sh.record_freeze(ip, got);
        }
    }
    if w.confirmed {
        sh.record_alive(key, idx);
    } else if t0.elapsed() >= STALL_AFTER && (w.sent < HANDSHAKE_SENT || w.sent >= REQUEST_SENT) {
        sh.log(|| {
            let why = if w.sent < HANDSHAKE_SENT { "клиент не закончил рукопожатие" } else { "сервер не ответил на запрос" };
            format!("[stall] {host}:{port} {name}: {why} ({} мс, от клиента {} Б)", t0.elapsed().as_millis(), w.sent)
        });
        sh.record_stall(key, idx);
    }
}

/// Перебирает стратегии. Без `hedge` — строго по очереди; с `hedge` следующая стратегия
/// стартует через `hedge` (или сразу после неудачи предыдущей), первая ответившая побеждает.
async fn race(
    sh: &Shared,
    key: &str,
    host: &str,
    port: u16,
    first: Arc<Vec<u8>>,
    order: &[usize],
    addrs: Vec<SocketAddr>,
    mut pending: Option<TcpStream>,
) -> Option<Win> {
    let cfg = &sh.cfg;
    let hedged = !cfg.hedge.is_zero();
    let deadline = Instant::now() + cfg.budget;
    type Done = (usize, usize, Result<(TcpStream, Vec<u8>), &'static str>, u128);
    let mut set: JoinSet<Done> = JoinSet::new();
    let (mut next, mut next_at) = (0usize, Instant::now());
    // неудача запомненного победителя засчитывается, только если другая стратегия
    // на том же узле сработала; если не сработало ничего, виноват узел, а не стратегия
    let mut failed_winner: Option<usize> = None;
    loop {
        if next > 0 && Instant::now() >= deadline {
            next = order.len(); // бюджет исчерпан: новых стратегий не запускаем
        }
        if next < order.len() && Instant::now() >= next_at && (hedged || set.is_empty()) {
            let (n, idx) = (next, order[next]);
            next += 1;
            next_at = Instant::now() + cfg.hedge;
            let up = pending.take();
            let (first, addrs) = (first.clone(), addrs.clone());
            let (delay, probe, ka) = (cfg.delay, cfg.probe, cfg.keepalive);
            set.spawn(async move {
                let t0 = Instant::now();
                let r = attempt(up, &addrs, &first, &STRATEGIES[idx], delay, probe, ka).await;
                (n, idx, r, t0.elapsed().as_millis())
            });
            continue;
        }
        if set.is_empty() && next >= order.len() {
            return None;
        }
        let wake = (hedged && next < order.len()).then_some(next_at);
        tokio::select! {
            r = set.join_next(), if !set.is_empty() => {
                if let Some(Ok((n, idx, res, ms))) = r {
                    let name = STRATEGIES[idx].name;
                    match res {
                        Ok((up, reply)) => {
                            sh.log(|| format!("[ok] {host}:{port} {name} (попытка {}, {ms} мс)", n + 1));
                            if let Some(f) = failed_winner {
                                if f != idx {
                                    sh.record_fail(key, f);
                                }
                            }
                            sh.record_win(key, idx);
                            return Some(Win { up, reply, idx });
                        }
                        Err(why) => {
                            sh.log(|| format!("[fail] {host}:{port} {name} → {why} ({ms} мс)"));
                            if sh.is_winner(key, idx) {
                                failed_winner = Some(idx);
                            }
                            next_at = Instant::now();
                        }
                    }
                }
            }
            _ = async {
                match wake {
                    Some(t) => sleep_until(TInstant::from_std(t)).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

enum First {
    /// целая первая TLS-запись (ClientHello)
    Hello(Vec<u8>),
    /// это не TLS-запись: уже прочитанные байты нужно отдать серверу как есть
    Other(Vec<u8>),
}

async fn read_first(client: &mut TcpStream) -> io::Result<First> {
    let mut hdr = [0u8; 5];
    client.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if hdr[0] != 0x16 || len > 16_900 {
        return Ok(First::Other(hdr.to_vec()));
    }
    let mut first = hdr.to_vec();
    first.resize(5 + len, 0);
    client.read_exact(&mut first[5..]).await?;
    Ok(First::Hello(first))
}

/// Первая строка запроса для журнала: не длиннее 80 знаков, непечатные заменены точками.
fn first_line(head: &str) -> String {
    head.lines().next().unwrap_or("").chars().take(80).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' }).collect()
}

async fn handle(mut client: TcpStream, sh: Arc<Shared>) -> io::Result<()> {
    let peer = client.peer_addr().ok();
    let head = match read_head(&mut client).await {
        Ok(h) => h,
        Err(e) => {
            if sh.cfg.proxy_auth.is_some() {
                sh.log_probe(peer, &format!("запрос не дошёл ({e})"));
            }
            return Err(e);
        }
    };
    if let Some(expected) = &sh.cfg.proxy_auth {
        if !proxy_auth_ok(&head, expected) {
            sh.log_probe(peer, &format!("нет верного пароля, запрос: {}", first_line(&head)));
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ytdpi\"\r\nConnection: close\r\n\r\n")
                .await?;
            return Ok(());
        }
    }
    let Some((host, port)) = parse_connect(&head) else {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let key = sh.key_for(&host, port);
    sh.log(|| format!("[req] {host}:{port}{}", if key.is_some() { "" } else { " (не из списка)" }));

    let (ips, dns_src) = match sh.resolver.lookup_src(&host, key.is_some()).await {
        Ok((v, src)) if !v.is_empty() => (v, src),
        _ => {
            sh.log(|| format!("[dns] {host}: имя не разрешилось"));
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await?;
            return Ok(());
        }
    };
    sh.log(|| {
        let via = if dns_src.starts_with("туннель") { " (через туннель)" } else { "" };
        format!("[dns] {host} → {}{via}", ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "))
    });
    let addrs: Vec<SocketAddr> = ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
    // все адреса недавно оказались недоступными: не тратим время на connect, сразу запасной путь
    if let Some(proxy) = &sh.cfg.fallback {
        // только для тех, до кого не устанавливается TCP: если TCP есть, а глух только обход, запасной путь
        // выберем после ClientHello (там известно имя из SNI, и туннель сам разрешит его)
        if addrs.iter().all(|a| sh.dead_kind(a.ip()) == Some(Dead::Tcp)) {
            let ready = || sh.log(|| format!("[fallback] {host}:{port} через {proxy}: TCP до адреса не проходил, не пробуем снова"));
            match tunnel_pass(&mut client, proxy, sh.cfg.fallback_auth.as_ref(), &host, port, ready).await {
                Ok(()) => return Ok(()),
                Err(e) => sh.log(|| format!("[fallback-fail] {host}:{port}: {e}; пробую напрямую")),
            }
        }
    }
    let upstream = match connect_any(&addrs, CONNECT_STAGGER, sh.cfg.connect_timeout, sh.cfg.keepalive).await {
        Ok(u) => u,
        Err(e) => {
            sh.log(|| format!("[connect] {host}:{port}: {e}"));
            // TCP до узла не установился (SYN теряется, нет маршрута): обходом такое не лечится, нужен туннель
            if let Some(proxy) = &sh.cfg.fallback {
                for a in &addrs {
                    sh.mark_dead(a.ip(), Dead::Tcp);
                }
                let ready = || sh.log(|| format!("[fallback] {host}:{port} через {proxy}: прямое соединение не установилось"));
                match tunnel_pass(&mut client, proxy, sh.cfg.fallback_auth.as_ref(), &host, port, ready).await {
                    Ok(()) => return Ok(()),
                    Err(e2) => sh.log(|| format!("[fallback-fail] {host}:{port}: {e2}")),
                }
            }
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await?;
            return Ok(());
        }
    };
    let addr = upstream.peer_addr()?;
    sh.forgive_tcp(addr.ip());
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let mut upstream = upstream;
    let (key, host, first) = match key {
        Some(key) => match read_first(&mut client).await? {
            First::Hello(first) => (key, host, first),
            First::Other(bytes) => {
                upstream.write_all(&bytes).await?;
                let _ = copy_bidirectional(&mut client, &mut upstream).await;
                return Ok(());
            }
        },
        None => {
            // обычный прямой путь; в режиме роутера сначала смотрим SNI
            if !(sh.cfg.sni_match && sh.cfg.ports.contains(&port)) {
                sh.log(|| format!("[direct] {host}:{port}"));
                let _ = copy_bidirectional(&mut client, &mut upstream).await;
                return Ok(());
            }
            let got = match timeout(Duration::from_secs(3), read_first(&mut client)).await {
                Ok(r) => r?,
                Err(_) => {
                    // клиент молчит (протокол, где первым говорит сервер) — просто прокладка
                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                    return Ok(());
                }
            };
            match got {
                First::Hello(first) => {
                    let sni = parse_sni(&first)
                        .and_then(|s| first.get(5 + s.start..5 + s.start + s.len))
                        .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase());
                    match sni.as_deref().and_then(|n| sh.key_for(n, port).map(|k| (k, n.to_string()))) {
                        Some((key, name)) => {
                            sh.log(|| format!("[sni] {host}:{port} → {name}"));
                            (key, name, first)
                        }
                        None => {
                            sh.log(|| format!("[direct] {host}:{port} sni={}", sni.as_deref().unwrap_or("-")));
                            upstream.write_all(&first).await?;
                            let _ = copy_bidirectional(&mut client, &mut upstream).await;
                            return Ok(());
                        }
                    }
                }
                First::Other(bytes) => {
                    sh.log(|| format!("[direct] {host}:{port} не TLS"));
                    upstream.write_all(&bytes).await?;
                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                    return Ok(());
                }
            }
        }
    };

    // повторные соединения идут сначала на тот же адрес, остальные — запасные
    let mut ordered = vec![addr];
    ordered.extend(addrs.iter().copied().filter(|a| *a != addr));

    let fb = sh.cfg.fallback.clone();
    // этот узел недавно не отвечал ни на одну стратегию: сразу в запасной путь
    if let Some(proxy) = &fb {
        if sh.is_dead(addr.ip()) {
            let ready = || sh.log(|| format!("[fallback] {host}:{port} ({}) через {proxy}: узел помечен глухим", addr.ip()));
            match via_fallback(&mut client, proxy, sh.cfg.fallback_auth.as_ref(), &host, port, &first, ready).await {
                Ok(()) => return Ok(()),
                Err(e) => sh.log(|| format!("[fallback-fail] {host}:{port}: {e}; пробую стратегии")),
            }
        }
    }

    // обход «проходит» (ServerHello приходит), но после него данные не идут ни с одной стратегией: идём в запасной путь
    if let Some(proxy) = &fb {
        if sh.all_stalled(&key) {
            let ready = || sh.log(|| format!("[fallback] {host}:{port} через {proxy}: стратегии зависают после ServerHello"));
            match via_fallback(&mut client, proxy, sh.cfg.fallback_auth.as_ref(), &host, port, &first, ready).await {
                Ok(()) => return Ok(()),
                Err(e) => sh.log(|| format!("[fallback-fail] {host}:{port}: {e}; пробую стратегии")),
            }
        }
    }

    let first = Arc::new(first);
    let order = sh.order(&key);
    let total = order.len();
    match race(&sh, &key, &host, port, first.clone(), &order, ordered, Some(upstream)).await {
        Some(w) => {
            if let Ok(pa) = w.up.peer_addr() {
                sh.forgive(pa.ip());
            }
            client.write_all(&w.reply).await?;
            relay_watched(&sh, &key, &host, port, w.idx, &w.reply, &mut client, w.up).await;
        }
        None => {
            sh.log(|| format!("[giveup] {host}:{port}: ни одна из {total} стратегий не сработала"));
            if let Some(proxy) = &fb {
                sh.mark_dead(addr.ip(), Dead::Hello);
                let ready = || sh.log(|| format!("[fallback] {host}:{port} ({}) через {proxy}", addr.ip()));
                if let Err(e) = via_fallback(&mut client, proxy, sh.cfg.fallback_auth.as_ref(), &host, port, &first, ready).await {
                    sh.log(|| format!("[fallback-fail] {host}:{port}: {e}"));
                }
            }
        }
    }
    Ok(())
}

async fn serve(listener: TcpListener, sh: Arc<Shared>) -> io::Result<()> {
    loop {
        let (sock, _) = listener.accept().await?;
        let sh = sh.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(sock, sh.clone()).await {
                sh.log(|| format!("[err] {e}"));
            }
        });
    }
}

/// Запускает прокси в фоне и возвращает реальный адрес (удобно с портом 0).
pub async fn start(cfg: Config) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(&cfg.listen).await?;
    let addr = listener.local_addr()?;
    let sh = Arc::new(Shared::new(cfg)?);
    tokio::spawn(serve(listener, sh));
    Ok(addr)
}

/// Запускает прокси и работает, пока процесс не завершён.
pub async fn run(cfg: Config) -> io::Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await?;
    eprintln!("ytdpi слушает http://{}", listener.local_addr()?);
    let sh = Arc::new(Shared::new(cfg)?);
    if sh.cfg.mobile {
        eprintln!(
            "режим: мобильные сети (проба {} мс, внахлёст {} мс, DNS: {})",
            sh.cfg.probe.as_millis(),
            sh.cfg.hedge.as_millis(),
            if sh.cfg.dns.is_empty() { "системный".to_string() } else { sh.cfg.dns.join(", ") }
        );
    }
    serve(listener, sh).await
}

// ---------- тесты ----------

#[cfg(test)]
mod tests {
    use super::*;

    /// Минимальный синтетический ClientHello с SNI.
    fn hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sn = vec![0u8];
        sn.extend((name.len() as u16).to_be_bytes());
        sn.extend(name);
        let mut list = (sn.len() as u16).to_be_bytes().to_vec();
        list.extend(sn);
        let mut ext = vec![0, 0];
        ext.extend((list.len() as u16).to_be_bytes());
        ext.extend(list);
        ext.extend([0, 0x0a, 0, 2, 0, 0x1d]); // ещё одно расширение после SNI

        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(4);
        body.extend([9u8; 4]); // session id
        body.extend([0, 4, 0x13, 1, 0x13, 2]); // cipher suites
        body.extend([1, 0]); // compression
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);

        let mut hs = vec![1, 0];
        hs.extend((body.len() as u16).to_be_bytes());
        hs.extend(body);
        record([3, 1], &hs)
    }

    fn records(mut w: &[u8]) -> Vec<&[u8]> {
        let mut v = vec![];
        while !w.is_empty() {
            let l = u16::from_be_bytes([w[3], w[4]]) as usize;
            v.push(&w[5..5 + l]);
            w = &w[5 + l..];
        }
        v
    }

    fn by_name(n: &str) -> &'static Strategy {
        STRATEGIES.iter().find(|s| s.name == n).unwrap()
    }

    #[test]
    fn finds_sni() {
        let h = hello("www.youtube.com");
        let s = parse_sni(&h).unwrap();
        assert_eq!(&h[5 + s.start..5 + s.start + s.len], b"www.youtube.com");
    }

    #[test]
    fn every_strategy_keeps_the_payload_intact() {
        let h = hello("rr1---sn-abc.googlevideo.com");
        for st in STRATEGIES {
            let wire = build_segments(&h, st).concat();
            let payload: Vec<u8> = records(&wire).concat();
            if st.case {
                // регистр SNI меняется намеренно, всё остальное — байт в байт
                assert_eq!(payload.to_ascii_lowercase(), h[5..].to_ascii_lowercase(), "стратегия {}", st.name);
            } else {
                assert_eq!(payload, &h[5..], "стратегия {}", st.name);
            }
        }
    }

    #[test]
    fn strategy_names_are_unique_and_none_is_last() {
        let mut names: Vec<_> = STRATEGIES.iter().map(|s| s.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), STRATEGIES.len());
        assert_eq!(STRATEGIES.last().unwrap().name, "none");
    }

    #[test]
    fn tlsrec_hides_full_sni_from_first_record() {
        let h = hello("www.youtube.com");
        let segs = build_segments(&h, by_name("tlsrec-sni-mid"));
        let wire = segs.concat();
        let recs = records(&wire);
        assert_eq!(recs.len(), 2);
        assert!(!String::from_utf8_lossy(recs[0]).contains("youtube"));
    }

    #[test]
    fn three_cuts_gives_four_records() {
        let h = hello("www.youtube.com");
        let wire = build_segments(&h, by_name("tlsrec-3cuts")).concat();
        assert_eq!(records(&wire).len(), 4);
    }

    #[test]
    fn tiny_strategies_make_many_pieces() {
        let h = hello("www.youtube.com");
        let wire = build_segments(&h, by_name("tlsrec-tiny")).concat();
        assert_eq!(records(&wire).len(), 7);
        let segs = build_segments(&h, by_name("split-tiny"));
        assert_eq!(segs.len(), 6);
        assert!(segs.iter().all(|s| !String::from_utf8_lossy(s).contains("youtube")));
    }

    #[test]
    fn sni_end_cut_lands_one_byte_before_the_end() {
        let h = hello("www.youtube.com");
        static ST: Strategy = s("t", &[Pos::SniEnd(-1)], &[]);
        let wire = build_segments(&h, &ST).concat();
        let recs = records(&wire);
        assert_eq!(recs.len(), 2);
        let sni = parse_sni(&h).unwrap();
        assert_eq!(recs[0].len(), sni.start + sni.len - 1);
    }

    #[test]
    fn case_strategy_changes_only_the_sni_letters() {
        let h = hello("www.youtube.com");
        let wire = build_segments(&h, by_name("case")).concat();
        let txt = String::from_utf8_lossy(&wire).into_owned();
        assert!(txt.contains("wWw.yOuTuBe.cOm"), "{txt:?}");
        assert_eq!(wire.len(), h.len());
        assert_eq!(wire.to_ascii_lowercase(), h.to_ascii_lowercase());
    }

    #[test]
    fn tcp_split_makes_segments_and_hides_sni() {
        let h = hello("www.youtube.com");
        let segs = build_segments(&h, by_name("split-sni+1"));
        assert_eq!(segs.len(), 2);
        assert!(!String::from_utf8_lossy(&segs[0]).contains("youtube"));
        assert_eq!(build_segments(&h, by_name("split-3way")).len(), 4);
    }

    #[test]
    fn none_is_passthrough() {
        let h = hello("www.youtube.com");
        assert_eq!(build_segments(&h, by_name("none")), vec![h]);
    }

    #[test]
    fn synthetic_hello_is_well_formed() {
        let h = synthetic_hello("www.youtube.com");
        assert_eq!(h[0], 0x16);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        let hs_len = ((h[6] as usize) << 16) | ((h[7] as usize) << 8) | h[8] as usize;
        assert_eq!(hs_len, h.len() - 9);
        let s = parse_sni(&h).unwrap();
        assert_eq!(&h[5 + s.start..5 + s.start + s.len], b"www.youtube.com");
        for st in STRATEGIES {
            // и все стратегии работают на нём без паники
            assert!(!build_segments(&h, st).is_empty());
        }
    }

    #[test]
    fn winner_goes_first_and_is_forgotten_after_two_failures() {
        let sh = Shared::new(Config::default()).unwrap();
        assert_eq!(sh.order("k")[0], 0);
        sh.record_win("k", 3);
        let o = sh.order("k");
        assert_eq!(o[0], 3);
        assert_eq!(o.len(), STRATEGIES.iter().filter(|s| !s.case).count());
        sh.record_fail("k", 3);
        assert_eq!(sh.order("k")[0], 3); // одной неудачи мало
        sh.record_fail("k", 3);
        assert_eq!(sh.order("k")[0], 0);
    }

    #[test]
    fn hostlist_matching() {
        let sh = Shared::new(Config::default()).unwrap();
        assert_eq!(sh.key_for("www.youtube.com", 443).as_deref(), Some("youtube.com"));
        assert_eq!(sh.key_for("RR1.googlevideo.com", 443).as_deref(), Some("googlevideo.com"));
        assert!(sh.key_for("notyoutube.com", 443).is_none());
        assert!(sh.key_for("example.com", 443).is_none());
        assert!(sh.key_for("youtube.com", 80).is_none());
    }

    #[test]
    fn unknown_strategy_is_an_error() {
        let cfg = Config { strategy: Some("нет-такой".into()), ..Config::default() };
        assert!(Shared::new(cfg).is_err());
    }

    #[test]
    fn mobile_profile_fills_defaults_but_respects_explicit_flags() {
        let mut c = Config::default();
        let mut it = ["--probe-ms", "2000", "--mobile", "--dns", "system"].iter().map(|s| s.to_string());
        while let Some(a) = it.next() {
            assert!(apply_flag(&mut c, &a, &mut it).unwrap());
        }
        c.finalize();
        assert_eq!(c.probe, Duration::from_millis(2000)); // задано явно — профиль не трогает
        assert!(c.dns.is_empty()); // "system" тоже явный выбор
        assert_eq!(c.hedge, Duration::from_millis(700));
        assert_eq!(c.budget, Duration::from_secs(30));
        assert!(c.keepalive);
        let mut d = Config::default();
        d.mobile = true;
        d.finalize();
        assert_eq!(d.probe, Duration::from_millis(3000));
        assert_eq!(d.dns, vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]);
    }

    fn cfg_from(args: &[String]) -> Config {
        let mut c = Config::default();
        let mut it = args.iter().cloned();
        while let Some(a) = it.next() {
            assert!(apply_flag(&mut c, &a, &mut it).unwrap(), "флаг {a}");
        }
        c
    }

    fn flags(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn router_profile_is_fast_and_respects_explicit_flags() {
        let mut c = cfg_from(&flags(&["--sni"]));
        c.finalize();
        assert_eq!(c.probe, Duration::from_millis(1000));
        assert_eq!(c.hedge, Duration::from_millis(250));
        assert_eq!(c.budget, Duration::from_millis(4000));

        let mut c = cfg_from(&flags(&["--sni", "--fallback", "127.0.0.1:1"]));
        c.finalize();
        assert_eq!(c.hedge, Duration::from_millis(200));
        assert_eq!(c.budget, Duration::from_millis(2000));

        let mut c = cfg_from(&flags(&["--sni", "--fallback", "127.0.0.1:1", "--hedge-ms", "0", "--probe-ms", "1500"]));
        c.finalize();
        assert!(c.hedge.is_zero());
        assert_eq!(c.probe, Duration::from_millis(1500));

        // без --sni (обычный режим) всё остаётся как было
        let mut c = cfg_from(&flags(&[]));
        c.finalize();
        assert_eq!(c.probe, Duration::from_millis(1500));
        assert!(c.hedge.is_zero());
    }

    #[test]
    fn dead_ip_cache_expires_and_can_be_disabled() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut cfg = Config::default();
        cfg.dead_ttl = Duration::from_millis(60);
        let sh = Shared::new(cfg).unwrap();
        assert!(!sh.is_dead(ip));
        sh.mark_dead(ip, Dead::Hello);
        assert!(sh.is_dead(ip));
        assert!(!sh.is_dead("203.0.113.8".parse().unwrap()));
        std::thread::sleep(Duration::from_millis(90));
        assert!(!sh.is_dead(ip));

        let mut cfg = Config::default();
        cfg.dead_ttl = Duration::ZERO;
        let sh = Shared::new(cfg).unwrap();
        sh.mark_dead(ip, Dead::Hello);
        assert!(!sh.is_dead(ip));
    }

    /// Минимальный SOCKS5-сервер для тестов: запоминает, куда просили подключиться, и что прислали следом.
    async fn mock_socks(replies: bool) -> (SocketAddr, Arc<Mutex<Vec<(String, u16, Vec<u8>)>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<(String, u16, Vec<u8>)>>> = Arc::new(Mutex::new(vec![]));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    s.read_exact(&mut g).await.unwrap();
                    assert_eq!(g, [5, 1, 0]);
                    s.write_all(&[5, 0]).await.unwrap();
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    assert_eq!(&h[..3], &[5, 1, 0]);
                    let host = match h[3] {
                        1 => {
                            let mut a = [0u8; 4];
                            s.read_exact(&mut a).await.unwrap();
                            IpAddr::from(a).to_string()
                        }
                        3 => {
                            let n = s.read_u8().await.unwrap() as usize;
                            let mut b = vec![0u8; n];
                            s.read_exact(&mut b).await.unwrap();
                            String::from_utf8(b).unwrap()
                        }
                        t => panic!("тип адреса {t}"),
                    };
                    let mut p = [0u8; 2];
                    s.read_exact(&mut p).await.unwrap();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    // ClientHello: заголовок записи + тело
                    let mut hdr = [0u8; 5];
                    s.read_exact(&mut hdr).await.unwrap();
                    let mut body = vec![0u8; u16::from_be_bytes([hdr[3], hdr[4]]) as usize];
                    s.read_exact(&mut body).await.unwrap();
                    let mut got = hdr.to_vec();
                    got.extend(body);
                    seen.lock().unwrap().push((host, u16::from_be_bytes(p), got));
                    if replies {
                        s.write_all(&[0x16, 3, 3, 0, 1, 2]).await.unwrap();
                    }
                    let mut sink = [0u8; 64];
                    while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
                });
            }
        });
        (addr, seen)
    }

    #[tokio::test]
    async fn socks5_connect_sends_domain_and_ip_requests() {
        let (addr, seen) = mock_socks(true).await;
        let proxy = addr.to_string();
        let mut s = socks5_connect(&proxy, "rr4---sn-x.googlevideo.com", 443, None).await.unwrap();
        s.write_all(&hello("rr4---sn-x.googlevideo.com")).await.unwrap();
        let mut r = [0u8; 6];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r[0], 0x16);
        let mut s = socks5_connect(&proxy, "192.0.2.9", 8443, None).await.unwrap();
        s.write_all(&hello("a.example")).await.unwrap();
        s.read_exact(&mut r).await.unwrap();
        let v = seen.lock().unwrap();
        assert_eq!((v[0].0.as_str(), v[0].1), ("rr4---sn-x.googlevideo.com", 443));
        assert_eq!((v[1].0.as_str(), v[1].1), ("192.0.2.9", 8443));
        assert_eq!(v[0].2, hello("rr4---sn-x.googlevideo.com"));
    }

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn proxy_auth_header_is_checked_strictly() {
        let ok = format!("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\nproxy-authorization: Basic {}\r\n\r\n", base64(b"u:p"));
        assert!(proxy_auth_ok(&ok, "u:p"));
        assert!(!proxy_auth_ok(&ok, "u:q"));
        assert!(!proxy_auth_ok("CONNECT a.example:443 HTTP/1.1\r\n\r\n", "u:p"));
        assert!(!proxy_auth_ok("CONNECT a.example:443 HTTP/1.1\r\nProxy-Authorization: Bearer abc\r\n\r\n", "u:p"));
        // the credentials must not be taken from the request line
        assert!(!proxy_auth_ok(&format!("CONNECT a.example:443 HTTP/1.1 Proxy-Authorization: Basic {}\r\n\r\n", base64(b"u:p")), "u:p"));
        assert!(split_auth("a:b").is_ok() && split_auth("nocolon").is_err() && split_auth(":x").is_err() && split_auth("x:").is_err());
    }

    /// SOCKS5-сервер, требующий логин и пароль (RFC 1929).
    async fn mock_socks_auth(user: &'static str, pass: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    if g != [5, 1, 2] {
                        let _ = s.write_all(&[5, 0xff]).await;
                        return;
                    }
                    s.write_all(&[5, 2]).await.unwrap();
                    let mut v = [0u8; 2];
                    s.read_exact(&mut v).await.unwrap();
                    let mut u = vec![0u8; v[1] as usize];
                    s.read_exact(&mut u).await.unwrap();
                    let pl = s.read_u8().await.unwrap() as usize;
                    let mut p = vec![0u8; pl];
                    s.read_exact(&mut p).await.unwrap();
                    if v[0] != 1 || u != user.as_bytes() || p != pass.as_bytes() {
                        let _ = s.write_all(&[1, 1]).await;
                        return;
                    }
                    s.write_all(&[1, 0]).await.unwrap();
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    let n = s.read_u8().await.unwrap() as usize;
                    let mut rest = vec![0u8; n + 2];
                    s.read_exact(&mut rest).await.unwrap();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    let mut sink = [0u8; 64];
                    while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn socks5_connect_with_username_and_password() {
        let addr = mock_socks_auth("user", "secret").await.to_string();
        let good = ("user".to_string(), "secret".to_string());
        let bad = ("user".to_string(), "wrong".to_string());
        assert!(socks5_connect(&addr, "a.example", 443, Some(&good)).await.is_ok());
        assert!(socks5_connect(&addr, "a.example", 443, Some(&bad)).await.is_err(), "wrong password");
        assert!(socks5_connect(&addr, "a.example", 443, None).await.is_err(), "a proxy that wants a password must not be used without one");
    }

    #[tokio::test]
    async fn listener_with_proxy_auth_answers_407_without_credentials() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let _ = target.accept().await;
            }
        });
        let args = flags(&["--listen", "127.0.0.1:0", "--hosts", "nothing.example", "--proxy-auth", "user:secret"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        let sh2 = sh.clone();
        tokio::spawn(serve(listener, sh));

        let ask = |extra: String| async move {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            c.write_all(format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n{extra}\r\n").as_bytes()).await.unwrap();
            timeout(Duration::from_secs(5), read_head(&mut c)).await.expect("no answer").unwrap()
        };
        assert!(ask(String::new()).await.starts_with("HTTP/1.1 407"));
        assert!(ask(format!("Proxy-Authorization: Basic {}\r\n", base64(b"user:wrong"))).await.starts_with("HTTP/1.1 407"));
        assert_eq!(sh2.probes.load(AtomicOrdering::Relaxed), 2, "оба отказа сосчитаны как чужие подключения");
        let good = ask(format!("Proxy-Authorization: Basic {}\r\n", base64(b"user:secret"))).await;
        assert!(good.starts_with("HTTP/1.1 200"), "{good}");
        assert_eq!(sh2.probes.load(AtomicOrdering::Relaxed), 2, "верный пароль чужим не считается");
        // подключение без запроса (скан порта) тоже считается
        drop(TcpStream::connect(proxy).await.unwrap());
        for _ in 0..50 {
            if sh2.probes.load(AtomicOrdering::Relaxed) == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sh2.probes.load(AtomicOrdering::Relaxed), 3);
    }

    #[test]
    fn first_line_is_short_and_printable() {
        assert_eq!(first_line("CONNECT a.example:443 HTTP/1.1\r\nHost: a\r\n\r\n"), "CONNECT a.example:443 HTTP/1.1");
        assert_eq!(first_line("\x05\x01\x00\r\n"), "...");
        assert_eq!(first_line(&"A".repeat(200)).len(), 80);
    }

    #[tokio::test]
    async fn socks5_connect_fails_cleanly_when_proxy_is_down() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        assert!(socks5_connect(&addr.to_string(), "a.example", 443, None).await.is_err());
    }

    /// Сервер, который принимает соединения и молчит (как узел, у которого режется рукопожатие);
    /// считает, сколько байт каждое соединение успело прислать.
    async fn silent_server() -> (SocketAddr, Arc<Mutex<Vec<usize>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let counts: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(vec![]));
        let c2 = counts.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let c = c2.clone();
                tokio::spawn(async move {
                    let mut total = 0;
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    c.lock().unwrap().push(total);
                });
            }
        });
        (addr, counts)
    }

    async fn connect_via_proxy(proxy: SocketAddr, target: SocketAddr, host: &str) -> (TcpStream, Duration, Vec<u8>) {
        let t0 = Instant::now();
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let head = read_head(&mut c).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c.write_all(&hello(host)).await.unwrap();
        let mut r = vec![0u8; 6];
        timeout(Duration::from_secs(5), c.read_exact(&mut r)).await.expect("ответ не пришёл").unwrap();
        (c, t0.elapsed(), r)
    }

    #[tokio::test]
    async fn giveup_goes_to_fallback_and_dead_node_skips_strategies() {
        let (silent, counts) = silent_server().await;
        let (socks, seen) = mock_socks(true).await;
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &silent.port().to_string(),
            "--sni", "--probe-ms", "200", "--hedge-ms", "20", "--budget-ms", "1000",
            "--fallback", &socks.to_string(), "--dead-ttl-s", "60",
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        // «запомненный победитель» не должен пострадать от узла, на котором не работает ничего
        sh.record_win("blocked.example", 3);
        tokio::spawn(serve(listener, sh.clone()));

        let (_c1, t1, r1) = connect_via_proxy(proxy, silent, "x.blocked.example").await;
        assert_eq!(r1[0], 0x16);
        assert!(t1 >= Duration::from_millis(200), "перебор стратегий должен был занять время: {t1:?}");
        assert!(sh.is_dead(silent.ip()));
        assert!(sh.is_winner("blocked.example", 3), "победитель не должен забываться из-за глухого узла");
        {
            let v = seen.lock().unwrap();
            assert_eq!(v.len(), 1);
            assert_eq!((v[0].0.as_str(), v[0].1), ("x.blocked.example", silent.port()));
            assert_eq!(v[0].2, hello("x.blocked.example"), "в запасной путь ClientHello уходит как есть");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let with_data = |c: &Arc<Mutex<Vec<usize>>>| c.lock().unwrap().iter().filter(|n| **n > 0).count();
        let before = with_data(&counts);
        assert!(before >= 1, "стратегии должны были что-то отправить на молчащий сервер");

        // второе соединение к тому же узлу: без перебора, сразу запасной путь
        let (_c2, t2, r2) = connect_via_proxy(proxy, silent, "y.blocked.example").await;
        assert_eq!(r2[0], 0x16);
        assert!(t2 < Duration::from_millis(150), "глухой узел должен обходиться мгновенно: {t2:?}");
        assert_eq!(seen.lock().unwrap().len(), 2);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(with_data(&counts), before, "на глухой узел не должно уходить ни одной пробы");
    }

    #[test]
    fn stalled_strategy_is_demoted_and_not_reelected() {
        let sh = Shared::new(Config::default()).unwrap();
        sh.record_win("k", 3);
        sh.record_stall("k", 3);
        assert_eq!(sh.order("k")[0], 3, "одного зависания мало");
        sh.record_stall("k", 3);
        let o = sh.order("k");
        assert_eq!(o[0], 0);
        assert_eq!(*o.last().unwrap(), 3, "зависавшая стратегия идёт последней");
        sh.record_win("k", 3);
        assert_eq!(sh.order("k")[0], 0, "зависавшая стратегия не становится победителем снова");
        // успешная передача данных снимает отметку
        sh.record_alive("k", 3);
        sh.record_win("k", 3);
        assert_eq!(sh.order("k")[0], 3);
    }

    #[test]
    fn log_goes_to_the_sink_when_verbose() {
        let got: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
        let g2 = got.clone();
        set_log_sink(Some(Arc::new(move |m: &str| g2.lock().unwrap().push(m.to_string()))));
        let mut cfg = Config::default();
        cfg.verbose = true;
        let sh = Shared::new(cfg).unwrap();
        sh.log(|| "hello".to_string());
        let quiet = Shared::new(Config::default()).unwrap();
        quiet.log(|| "not logged".to_string());
        set_log_sink(None);
        assert_eq!(*got.lock().unwrap(), vec!["hello".to_string()]);
    }

    #[test]
    fn tls_record_tracker_sees_cut_records() {
        let mut r = Records::default();
        r.feed(&[0x16, 3, 3, 0, 2, 1, 1]);
        assert!(!r.mid_record(), "запись целая");
        r.feed(&[0x17, 3, 3, 0x4E, 0x20]);
        assert!(r.mid_record(), "заголовок есть, тела нет");
        r.feed(&vec![0u8; 19_999]);
        assert!(r.mid_record());
        r.feed(&[0]);
        assert!(!r.mid_record());
        r.feed(&[0x17, 3]);
        assert!(r.mid_record(), "заголовок оборван");
        let mut bad = Records::default();
        bad.feed(&[0x47, 0x45, 0x54, 0x20, 0x2f]);
        assert!(!bad.mid_record(), "не TLS: вывода нет");
    }

    #[test]
    fn two_freezes_mark_the_ip_dead_and_big_transfer_clears_it() {
        let mut cfg = Config::default();
        cfg.fallback = Some("127.0.0.1:1".to_string());
        let sh = Shared::new(cfg).unwrap();
        let ip: IpAddr = "203.0.113.50".parse().unwrap();
        sh.record_freeze(ip, 16_000);
        assert!(!sh.is_dead(ip), "одного раза мало");
        sh.record_freeze(ip, 17_000);
        assert_eq!(sh.dead_kind(ip), Some(Dead::Freeze));
        sh.forgive(ip);
        assert_eq!(sh.dead_kind(ip), Some(Dead::Freeze), "удачное рукопожатие метку не снимает");
        sh.clear_freeze(ip);
        assert!(!sh.is_dead(ip), "большой обмен без заморозки метку снимает");
        // без запасного пути метку не ставим
        let sh2 = Shared::new(Config::default()).unwrap();
        sh2.record_freeze(ip, 16_000);
        sh2.record_freeze(ip, 16_000);
        assert!(!sh2.is_dead(ip));
    }

    /// Сервер: ответ на ClientHello, после «рукопожатия» клиента присылает заголовок записи на `claim` Б и `sent` Б тела, дальше молчит.
    async fn hello_then_partial_record(claim: u16, sent: usize) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = s.write_all(&[0x16, 3, 3, 0, 1, 2]).await;
                    }
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let mut v = vec![0x17, 3, 3, (claim >> 8) as u8, claim as u8];
                        v.extend(std::iter::repeat(7u8).take(sent));
                        let _ = s.write_all(&v).await;
                    }
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    /// Один «клиент»: ClientHello, 64 байта своей части рукопожатия, читает `sent` Б, ждёт и закрывает.
    async fn freeze_round(proxy: SocketAddr, target: SocketAddr, sent: usize, wait: Duration) {
        let (mut c, _, _) = connect_via_proxy(proxy, target, "x.blocked.example").await;
        c.write_all(&[0u8; 64]).await.unwrap();
        let mut got = vec![0u8; 5 + sent];
        timeout(Duration::from_secs(2), c.read_exact(&mut got)).await.expect("данные не пришли").unwrap();
        tokio::time::sleep(wait).await;
        drop(c);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn frozen_connections_mark_the_ip_and_go_to_fallback() {
        let target = hello_then_partial_record(20_000, 5_000).await;
        let (socks, seen) = mock_socks(true).await;
        let (proxy, sh) = stall_proxy(target, &["--fallback", &socks.to_string()]).await;
        for _ in 0..2 {
            freeze_round(proxy, target, 5_000, FREEZE_IDLE + Duration::from_millis(200)).await;
        }
        assert_eq!(sh.dead_kind(target.ip()), Some(Dead::Freeze));
        let (_c, t, r) = connect_via_proxy(proxy, target, "x.blocked.example").await;
        assert_eq!(r[0], 0x16);
        assert!(t < Duration::from_millis(300), "должен идти сразу в запасной путь: {t:?}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn quiet_connection_with_complete_records_is_not_a_freeze() {
        // ответ целиком, дальше тишина: обычное простаивающее соединение
        let target = hello_then_partial_record(5_000, 5_000).await;
        let (socks, _seen) = mock_socks(true).await;
        let (proxy, sh) = stall_proxy(target, &["--fallback", &socks.to_string()]).await;
        for _ in 0..3 {
            freeze_round(proxy, target, 5_000, FREEZE_IDLE + Duration::from_millis(200)).await;
        }
        assert!(!sh.is_dead(target.ip()));
    }

    #[tokio::test]
    async fn cut_record_without_a_long_silence_is_not_a_freeze() {
        // клиент закрыл сам, пока сервер ещё мог досылать
        let target = hello_then_partial_record(20_000, 5_000).await;
        let (socks, _seen) = mock_socks(true).await;
        let (proxy, sh) = stall_proxy(target, &["--fallback", &socks.to_string()]).await;
        for _ in 0..3 {
            freeze_round(proxy, target, 5_000, Duration::from_millis(50)).await;
        }
        assert!(!sh.is_dead(target.ip()));
    }

    #[test]
    fn dns_tunnel_flag_needs_a_fallback() {
        let mut cfg = Config::default();
        let mut it = std::iter::empty::<String>();
        assert!(apply_flag(&mut cfg, "--dns-tunnel", &mut it).unwrap());
        assert!(cfg.dns_tunnel);
        assert!(Shared::new(cfg.clone()).is_err(), "без --fallback туннеля нет");
        cfg.fallback = Some("127.0.0.1:1".to_string());
        assert!(Shared::new(cfg).is_ok());
    }

    #[test]
    fn many_stalled_strategies_mean_fallback() {
        let sh = Shared::new(Config::default()).unwrap();
        for i in 0..STALL_STRATEGIES - 1 {
            sh.record_stall("k", i);
            sh.record_stall("k", i);
        }
        assert!(!sh.all_stalled("k"));
        sh.record_stall("k", STALL_STRATEGIES - 1);
        assert!(!sh.all_stalled("k"), "одно зависание не считается");
        sh.record_stall("k", STALL_STRATEGIES - 1);
        assert!(sh.all_stalled("k"));
        assert!(!sh.all_stalled("other"));
    }

    /// Сервер отвечает ServerHello-подобным ответом на первый пакет и дальше молчит.
    async fn hello_then_silent() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = s.write_all(&[0x16, 3, 3, 0, 1, 2]).await;
                    }
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    /// Как hello_then_silent, но после «рукопожатия» клиента отвечает (как сервер, присылающий тикеты или SETTINGS).
    async fn hello_then_answers() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = s.write_all(&[0x16, 3, 3, 0, 1, 2]).await;
                    }
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {
                        let _ = s.write_all(&[0x17, 3, 3, 0, 1, 2]).await;
                    }
                });
            }
        });
        addr
    }

    async fn stall_proxy(target: SocketAddr, extra: &[&str]) -> (SocketAddr, Arc<Shared>) {
        let port = target.port().to_string();
        let mut v = vec![
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", port.as_str(),
            "--sni", "--probe-ms", "500", "--hedge-ms", "0", "--budget-ms", "1000",
        ];
        v.extend_from_slice(extra);
        let args = flags(&v);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh.clone()));
        (proxy, sh)
    }

    #[tokio::test]
    async fn connection_that_goes_quiet_after_server_hello_demotes_the_strategy() {
        let target = hello_then_silent().await;
        let (proxy, sh) = stall_proxy(target, &[]).await;
        let first = sh.order("blocked.example")[0];
        for _ in 0..2 {
            // клиент получил ответ, но «рукопожатия» не продолжил: ждёт, как при потерянном хвосте ответа
            let (c, _, r) = connect_via_proxy(proxy, target, "x.blocked.example").await;
            assert_eq!(r[0], 0x16);
            tokio::time::sleep(STALL_AFTER + Duration::from_millis(200)).await;
            drop(c);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let o = sh.order("blocked.example");
        assert_ne!(o[0], first, "после двух зависаний первой должна идти другая стратегия");
        assert_eq!(*o.last().unwrap(), first);
    }

    #[tokio::test]
    async fn short_and_idle_connections_do_not_count_as_stalls() {
        let target = hello_then_silent().await;
        let (proxy, sh) = stall_proxy(target, &[]).await;
        let first = sh.order("blocked.example")[0];
        for _ in 0..3 {
            // закрыто клиентом сразу: вывода нет
            let (c, _, _) = connect_via_proxy(proxy, target, "x.blocked.example").await;
            drop(c);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // клиент закончил рукопожатие (64 байта), запроса нет, сервер молчит: тоже вывода нет
        for _ in 0..3 {
            let (mut c, _, _) = connect_via_proxy(proxy, target, "x.blocked.example").await;
            c.write_all(&[0u8; 64]).await.unwrap();
            tokio::time::sleep(STALL_AFTER + Duration::from_millis(200)).await;
            drop(c);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(sh.order("blocked.example")[0], first);
    }

    #[tokio::test]
    async fn silence_after_a_request_counts_as_stall() {
        let target = hello_then_silent().await;
        let (proxy, sh) = stall_proxy(target, &[]).await;
        let first = sh.order("blocked.example")[0];
        for _ in 0..2 {
            let (mut c, _, _) = connect_via_proxy(proxy, target, "x.blocked.example").await;
            c.write_all(&[0u8; 400]).await.unwrap();
            tokio::time::sleep(STALL_AFTER + Duration::from_millis(200)).await;
            drop(c);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_ne!(sh.order("blocked.example")[0], first);
    }

    #[tokio::test]
    async fn working_connection_keeps_the_strategy() {
        let target = hello_then_answers().await;
        let (proxy, sh) = stall_proxy(target, &[]).await;
        let first = sh.order("blocked.example")[0];
        for _ in 0..3 {
            let (mut c, _, _) = connect_via_proxy(proxy, target, "x.blocked.example").await;
            c.write_all(&[0u8; 64]).await.unwrap();
            let mut r = [0u8; 6];
            timeout(Duration::from_secs(2), c.read_exact(&mut r)).await.expect("нет данных").unwrap();
            tokio::time::sleep(STALL_AFTER + Duration::from_millis(200)).await;
            drop(c);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(sh.is_winner("blocked.example", first));
    }

    #[tokio::test]
    async fn all_strategies_stalled_goes_to_fallback() {
        let target = hello_then_silent().await;
        let (socks, seen) = mock_socks(true).await;
        let (proxy, sh) = stall_proxy(target, &["--fallback", &socks.to_string()]).await;
        for i in 0..STALL_STRATEGIES {
            sh.record_stall("blocked.example", i);
            sh.record_stall("blocked.example", i);
        }
        let (_c, t, r) = connect_via_proxy(proxy, target, "x.blocked.example").await;
        assert_eq!(r[0], 0x16);
        assert!(t < Duration::from_millis(300), "должен идти сразу в запасной путь: {t:?}");
        let v = seen.lock().unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, "x.blocked.example");
    }

    fn dead_cfg(ttl: u64, max: u64) -> Config {
        let mut cfg = Config::default();
        cfg.dead_ttl = Duration::from_secs(ttl);
        cfg.dead_max = Duration::from_secs(max);
        cfg
    }

    #[test]
    fn dead_ttl_grows_after_repeated_failures_and_is_capped() {
        let sh = Shared::new(dead_cfg(600, 3600)).unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t0), Some((Duration::from_secs(600), 1)));
        // параллельное соединение дошло до того же вывода в пределах срока: серию не удлиняем
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t0 + Duration::from_secs(5)), None);
        assert!(sh.dead_kind_at(ip, t0 + Duration::from_secs(599)).is_some());
        assert!(sh.dead_kind_at(ip, t0 + Duration::from_secs(601)).is_none());
        // неудача после истечения срока: срок вдвое больше
        let t1 = t0 + Duration::from_secs(700);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t1), Some((Duration::from_secs(1200), 2)));
        let t2 = t1 + Duration::from_secs(1300);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t2), Some((Duration::from_secs(2400), 3)));
        // 4800 больше верхней границы 3600
        let t3 = t2 + Duration::from_secs(2500);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t3), Some((Duration::from_secs(3600), 4)));
        // давно ничего не было: серия забыта
        let t4 = t3 + Duration::from_secs(3600 + 3601);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t4), Some((Duration::from_secs(600), 1)));
    }

    #[test]
    fn success_forgets_the_failure_streak() {
        let sh = Shared::new(dead_cfg(600, 3600)).unwrap();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        sh.mark_dead_at(ip, Dead::Hello, t0);
        let t1 = t0 + Duration::from_secs(700);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t1), Some((Duration::from_secs(1200), 2)));
        sh.forgive(ip);
        let t2 = t1 + Duration::from_secs(1300);
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, t2), Some((Duration::from_secs(600), 1)), "после удачи серия с нуля");
        // TCP-успех снимает только метку «TCP не проходит»
        let tcp: IpAddr = "203.0.113.10".parse().unwrap();
        sh.mark_dead_at(tcp, Dead::Tcp, t2);
        sh.mark_dead_at(ip, Dead::Hello, t2 + Duration::from_secs(1));
        sh.forgive_tcp(tcp);
        sh.forgive_tcp(ip);
        assert!(sh.dead_kind_at(tcp, t2 + Duration::from_secs(2)).is_none(), "метка «TCP не проходит» снята");
        assert!(sh.dead_kind_at(ip, t2 + Duration::from_secs(2)).is_some(), "метку «рукопожатие» TCP-успех не снимает");
    }

    #[test]
    fn disabled_dead_memory_stays_disabled() {
        let sh = Shared::new(dead_cfg(0, 3600)).unwrap();
        let ip: IpAddr = "203.0.113.11".parse().unwrap();
        assert_eq!(sh.mark_dead_at(ip, Dead::Hello, Instant::now()), None);
        assert!(!sh.is_dead(ip));
    }

    #[test]
    fn dead_memory_survives_restart_and_drops_stale_entries() {
        let path = std::env::temp_dir().join(format!("ytdpi-dead-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut cfg = dead_cfg(600, 3600);
        cfg.dead_file = Some(path.clone());
        let sh = Shared::new(cfg.clone()).unwrap();
        let ip: IpAddr = "203.0.113.16".parse().unwrap();
        let now = Instant::now();
        sh.mark_dead_at(ip, Dead::Hello, now);
        sh.mark_dead_at(ip, Dead::Hello, now + Duration::from_secs(700)); // вторая подряд: 1200 с
        // «перезапуск»: новое состояние из файла
        let sh2 = Shared::new(cfg.clone()).unwrap();
        assert_eq!(sh2.dead.lock().unwrap().get(&ip).map(|e| e.streak), Some(2), "серия не теряется");
        assert!(sh2.dead_kind(ip).is_some(), "метка действует и после перезапуска");
        // устаревшая запись (старше верхней границы) и «из будущего» с битыми часами
        let u = unix_now();
        std::fs::write(
            &path,
            format!("203.0.113.1 hello 3 {}\n203.0.113.2 tcp 1 {}\nмусор\n203.0.113.3 hello 1 {}\n", u - 3700, u - 60, u + 10_000_000),
        )
        .unwrap();
        let sh3 = Shared::new(cfg).unwrap();
        let _ = std::fs::remove_file(&path);
        let d = sh3.dead.lock().unwrap();
        assert!(!d.contains_key(&"203.0.113.1".parse::<IpAddr>().unwrap()), "устаревшее отброшено");
        assert!(d.contains_key(&"203.0.113.2".parse::<IpAddr>().unwrap()), "в пределах границы серия помнится");
        let far = d.get(&"203.0.113.3".parse::<IpAddr>().unwrap()).unwrap();
        assert!(far.until <= Instant::now() + Duration::from_secs(3601), "срок из будущего обрезан верхней границей");
    }

    #[tokio::test]
    async fn without_fallback_giveup_just_closes() {
        let (silent, _) = silent_server().await;
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &silent.port().to_string(),
            "--sni", "--strategy", "none", "--probe-ms", "150", "--hedge-ms", "0", "--budget-ms", "500",
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh.clone()));
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {silent} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        read_head(&mut c).await.unwrap();
        c.write_all(&hello("a.blocked.example")).await.unwrap();
        let mut b = [0u8; 8];
        let n = timeout(Duration::from_secs(3), c.read(&mut b)).await.expect("соединение должно закрыться").unwrap();
        assert_eq!(n, 0);
        assert!(!sh.is_dead(silent.ip()), "без запасного пути узел глухим не помечаем");
    }

    #[tokio::test]
    async fn dead_node_with_broken_fallback_still_tries_strategies() {
        // «хороший» узел: на любой ClientHello отвечает записью handshake
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = good.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let _ = s.write_all(&[0x16, 3, 3, 0, 1, 2]).await;
                    }
                    let mut sink = [0u8; 64];
                    while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
                });
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_proxy = closed.local_addr().unwrap();
        drop(closed);
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &good_addr.port().to_string(),
            "--sni", "--strategy", "none", "--fallback", &dead_proxy.to_string(),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        sh.mark_dead(good_addr.ip(), Dead::Hello);
        tokio::spawn(serve(listener, sh));
        let (_c, _t, r) = connect_via_proxy(proxy, good_addr, "a.blocked.example").await;
        assert_eq!(r[0], 0x16);
    }

    #[test]
    fn case_strategies_are_never_in_auto_order() {
        let sh = Shared::new(Config::default()).unwrap();
        let order = sh.order("googlevideo.com");
        assert!(!order.is_empty());
        assert!(order.iter().all(|i| !STRATEGIES[*i].case), "case* не должны участвовать в автоподборе");
        // но none остаётся последней
        assert_eq!(STRATEGIES[*order.last().unwrap()].name, "none");
        // а при явном разрешении возвращаются
        let mut cfg = Config::default();
        cfg.allow_case = true;
        let sh = Shared::new(cfg).unwrap();
        assert!(sh.order("x").iter().any(|i| STRATEGIES[*i].case));
        // явная фиксированная стратегия работает как раньше
        let mut cfg = Config::default();
        cfg.strategy = Some("case".into());
        let sh = Shared::new(cfg).unwrap();
        assert_eq!(sh.order("x").len(), 1);
    }

    #[test]
    fn saved_case_winner_is_ignored() {
        let path = std::env::temp_dir().join(format!("ytdpi-state-{}.txt", std::process::id()));
        std::fs::write(&path, "googlevideo.com=case+tlsrec-sni-mid\nwww.youtube.com=tlsrec-sni-mid\n").unwrap();
        let mut cfg = Config::default();
        cfg.state_file = Some(path.clone());
        let sh = Shared::new(cfg).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(sh.state.lock().unwrap().get("googlevideo.com").is_none(), "победитель case* должен быть отброшен");
        let o = sh.order("googlevideo.com");
        assert_eq!(STRATEGIES[o[0]].name, "tlsrec-sni-mid", "порядок начинается с первой обычной стратегии");
        assert_eq!(sh.state.lock().unwrap().get("www.youtube.com").and_then(|s| s.winner), Some(0));
    }

    /// Закрытый порт: connect сразу получает отказ (как узел, до которого TCP не устанавливается).
    async fn closed_port() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        drop(l);
        a
    }

    #[tokio::test]
    async fn failed_tcp_connect_goes_to_fallback_and_is_remembered() {
        let dead = closed_port().await;
        let (socks, seen) = mock_socks(true).await;
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &dead.port().to_string(),
            "--sni", "--fallback", &socks.to_string(), "--dead-ttl-s", "60",
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh.clone()));

        // CONNECT к недоступному IP: вместо 502 клиент получает 200, ClientHello уходит в туннель
        let (_c1, _t1, r1) = connect_via_proxy(proxy, dead, "x.blocked.example").await;
        assert_eq!(r1[0], 0x16);
        assert!(sh.is_dead(dead.ip()));
        {
            let v = seen.lock().unwrap();
            assert_eq!(v.len(), 1);
            assert_eq!((v[0].0.as_str(), v[0].1), ("127.0.0.1", dead.port()), "для голого IP в запасной путь уходит IP");
            assert_eq!(v[0].2, hello("x.blocked.example"));
        }
        // повторное соединение: connect вообще не пробуется
        let (_c2, t2, r2) = connect_via_proxy(proxy, dead, "y.blocked.example").await;
        assert_eq!(r2[0], 0x16);
        assert!(t2 < Duration::from_millis(150), "{t2:?}");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn failed_tcp_connect_uses_the_name_for_hostname_connect() {
        let dead = closed_port().await;
        let (socks, seen) = mock_socks(true).await;
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "localhost", "--ports", &dead.port().to_string(),
            "--sni", "--fallback", &socks.to_string(),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh));
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT localhost:{} HTTP/1.1\r\n\r\n", dead.port()).as_bytes()).await.unwrap();
        let head = read_head(&mut c).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c.write_all(&hello("localhost")).await.unwrap();
        let mut r = [0u8; 6];
        timeout(Duration::from_secs(5), c.read_exact(&mut r)).await.expect("нет ответа").unwrap();
        assert_eq!(r[0], 0x16);
        let v = seen.lock().unwrap();
        assert_eq!((v[0].0.as_str(), v[0].1), ("localhost", dead.port()), "при CONNECT по имени в запасной путь уходит имя");
    }

    #[tokio::test]
    async fn failed_tcp_connect_without_fallback_is_still_502() {
        let dead = closed_port().await;
        let args = flags(&["--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &dead.port().to_string(), "--sni"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh));
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {dead} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let head = read_head(&mut c).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    }

    #[tokio::test]
    async fn failed_tcp_connect_with_broken_fallback_is_502() {
        let dead = closed_port().await;
        let broken = closed_port().await;
        let args = flags(&[
            "--listen", "127.0.0.1:0", "--hosts", "blocked.example", "--ports", &dead.port().to_string(),
            "--sni", "--fallback", &broken.to_string(),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let sh = Arc::new(Shared::new(cfg_from(&args)).unwrap());
        tokio::spawn(serve(listener, sh));
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {dead} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let head = read_head(&mut c).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    }

    #[test]
    fn router_profile_shortens_connect_timeout_only_with_fallback() {
        let mut c = cfg_from(&flags(&["--sni", "--fallback", "127.0.0.1:1"]));
        c.finalize();
        assert_eq!(c.connect_timeout, Duration::from_secs(4));
        let mut c = cfg_from(&flags(&["--sni", "--fallback", "127.0.0.1:1", "--connect-ms", "7000"]));
        c.finalize();
        assert_eq!(c.connect_timeout, Duration::from_millis(7000));
        let mut c = cfg_from(&flags(&["--sni"]));
        c.finalize();
        assert_eq!(c.connect_timeout, Duration::from_secs(10));
    }

    #[test]
    fn bad_dns_is_an_error() {
        let cfg = Config { dns: vec!["не-адрес".into()], ..Config::default() };
        assert!(Shared::new(cfg).is_err());
    }
}
