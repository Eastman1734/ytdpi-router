//! `ytdpi --diagnose`: пошаговая проверка сети без mpv и yt-dlp.
//! Показывает, что именно ломается: DNS, TCP до адреса, или TLS-рукопожатие
//! (и какие стратегии его пробивают), и делает вывод.

use crate::{
    build_segments,
    net::{connect_any, dns_udp, is_bogon, system_lookup},
    send_and_probe, synthetic_hello, Config, Strategy, E_CLOSED, E_RESET, E_TIMEOUT, STRATEGIES,
};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout};

const PROBE: Duration = Duration::from_millis(2500);

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Hello(u128),
    Alert(u8, u128),
    Reset(u128),
    Closed(u128),
    Timeout,
    Write,
    NoTcp(String),
}

impl Outcome {
    /// Сервер ответил настоящим TLS-ответом — значит, сеть рукопожатие пропустила.
    pub fn passed(&self) -> bool {
        matches!(self, Outcome::Hello(_) | Outcome::Alert(..))
    }
    fn text(&self) -> String {
        match self {
            Outcome::Hello(ms) => format!("ServerHello за {ms} мс — ПРОХОДИТ"),
            Outcome::Alert(c, ms) => format!("TLS-alert {c} за {ms} мс — сервер ответил, проходит"),
            Outcome::Reset(ms) => format!("RST за {ms} мс — соединение рвут"),
            Outcome::Closed(ms) => format!("соединение закрыто (FIN) за {ms} мс"),
            Outcome::Timeout => "тишина: пакеты теряются".into(),
            Outcome::Write => "ошибка записи".into(),
            Outcome::NoTcp(e) => format!("TCP не установился: {e}"),
        }
    }
}

fn err_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut => "таймаут".into(),
        ConnectionRefused => "отказ (RST)".into(),
        ConnectionReset => "сброс (RST)".into(),
        _ => e.to_string(),
    }
}

async fn tcp_probe(addr: SocketAddr) -> Result<u128, String> {
    let t0 = Instant::now();
    match timeout(Duration::from_secs(4), TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Ok(t0.elapsed().as_millis()),
        Ok(Err(e)) => Err(err_text(&e)),
        Err(_) => Err("таймаут".into()),
    }
}

async fn tls_probe(addr: SocketAddr, sni: &str, st: &Strategy) -> Outcome {
    let mut s = match connect_any(&[addr], Duration::from_millis(300), Duration::from_secs(4), false).await {
        Ok(s) => s,
        Err(e) => return Outcome::NoTcp(err_text(&e)),
    };
    let t0 = Instant::now();
    let segs = build_segments(&synthetic_hello(sni), st);
    match send_and_probe(&mut s, &segs, Duration::from_millis(10), PROBE).await {
        Ok(r) => {
            let ms = t0.elapsed().as_millis();
            match r[0] {
                0x16 => Outcome::Hello(ms),
                0x15 => Outcome::Alert(r.get(6).copied().unwrap_or(0), ms),
                _ => Outcome::Alert(0, ms),
            }
        }
        Err(e) if e == E_TIMEOUT => Outcome::Timeout,
        Err(e) if e == E_RESET => Outcome::Reset(t0.elapsed().as_millis()),
        Err(e) if e == E_CLOSED => Outcome::Closed(t0.elapsed().as_millis()),
        Err(_) => Outcome::Write,
    }
}

fn fmt_ips(v: &[IpAddr]) -> String {
    if v.is_empty() {
        return "—".into();
    }
    v.iter()
        .map(|ip| if is_bogon(*ip) { format!("{ip} (ПОДМЕНА?)") } else { ip.to_string() })
        .collect::<Vec<_>>()
        .join(", ")
}

fn v4_first(mut v: Vec<IpAddr>) -> Vec<IpAddr> {
    v.sort_by_key(|ip| ip.is_ipv6());
    v.dedup();
    v
}

async fn public_lookup(public: &[SocketAddr], host: &str) -> Vec<(SocketAddr, Option<Vec<IpAddr>>)> {
    let mut out = vec![];
    for s in public {
        let a = dns_udp(*s, host, false, Duration::from_millis(1200));
        let b = dns_udp(*s, host, true, Duration::from_millis(1200));
        let (a, b) = tokio::join!(a, b);
        out.push((*s, match (a, b) {
            (Err(_), Err(_)) => None,
            (a, b) => {
                let mut v = a.unwrap_or_default();
                v.extend(b.unwrap_or_default());
                Some(v4_first(v))
            }
        }));
    }
    out
}

fn say(s: &str) {
    println!("{s}");
    let _ = std::io::stdout().flush();
}

pub struct Findings {
    /// нашёлся хотя бы один настоящий (не подставной) адрес YouTube
    pub dns_ok: bool,
    /// DNS отдаёт частные/локальные адреса вместо настоящих
    pub dns_fake: bool,
    pub ctrl_tcp: bool,
    pub tgt_tcp: bool,
    pub neutral_on_tgt: Option<Outcome>,
    pub yt_on_ctrl: Option<Outcome>,
    pub strategies: Vec<(&'static str, Outcome)>,
}

pub fn verdict(f: &Findings) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    if !f.dns_ok {
        v.push(if f.dns_fake {
            "DNS отдаёт для YouTube подставной адрес (частный/локальный). Запускайте с --dns 8.8.8.8,1.1.1.1 (в ytplay --mobile это включено). Если и публичные DNS отдают подмену, оператор перехватывает UDP/53 целиком, и тогда нужен DNS поверх HTTPS (в этой версии его нет).".to_string()
        } else {
            "Имя www.youtube.com не разрешается ни системным, ни публичными DNS: нет сети, либо UDP/53 режется целиком. Остальное проверить нельзя; убедитесь, что интернет вообще есть (откройте любой сайт).".to_string()
        });
        return v;
    }
    match (f.ctrl_tcp, f.tgt_tcp) {
        (false, false) => {
            v.push("TCP не устанавливается ни до YouTube, ни до контрольных сайтов: сеть офлайн либо включён режим белых списков (открыто только разрешённое). Обход DPI здесь бессилен: нужен канал вне сети оператора или ждать снятия ограничений.".into());
            return v;
        }
        (true, false) => {
            v.push("Контрольные сайты открываются, а Google/YouTube по TCP нет: адрес режется по IP (или DNS вернул негодный адрес — см. п.1). Подбор стратегий не поможет, нужен другой маршрут (VPN/прокси-мост).".into());
            return v;
        }
        (false, true) => v.push("Контрольные сайты недоступны, хотя YouTube по TCP отвечает: возможно, заблокированы сами контрольные — выводы по ним ненадёжны.".into()),
        _ => {}
    }
    let passed = |o: &Option<Outcome>| o.as_ref().map_or(false, |x| x.passed());
    if f.strategies.iter().any(|(n, o)| *n == "none" && o.passed()) {
        v.push("Рукопожатие с SNI YouTube проходит и без обхода: DPI не режет ClientHello. Если видео всё равно не идёт или тормозит, режется или замедляется сам поток данных (по IP узлов googlevideo), и дробление тут не поможет.".into());
        return v;
    }
    let winners: Vec<&str> = f
        .strategies
        .iter()
        .filter(|(n, o)| *n != "none" && !n.starts_with("case") && o.passed())
        .map(|(n, _)| *n)
        .collect();
    if !winners.is_empty() {
        v.push(format!(
            "Без обхода рукопожатие режется, но проходит со стратегиями: {}. Запускайте ytplay --mobile (прокси сам выберет и запомнит).",
            winners.join(", ")
        ));
    } else if passed(&f.neutral_on_tgt) {
        v.push("Режется имя YouTube в SNI, и ни одна из стратегий дробления не пробивает: DPI собирает TCP-поток и TLS-записи. Нужны fake-пакеты/disorder (WinDivert, zapret) либо обход через прокси-сервер или VPN.".into());
        if passed(&f.yt_on_ctrl) {
            v.push("(SNI YouTube на посторонний адрес проходит: фильтр срабатывает только для адресов Google.)".into());
        }
    } else {
        v.push("Не проходит даже нейтральный SNI на адрес Google: фильтруется адрес или подсеть, а не имя. Дробление ClientHello бесполезно, нужен другой маршрут (VPN/прокси-мост).".into());
    }
    v
}

pub async fn run(_cfg: &Config) -> i32 {
    let target = "www.youtube.com";
    let public: Vec<SocketAddr> = ["8.8.8.8:53", "1.1.1.1:53"].iter().map(|s| s.parse().unwrap()).collect();
    say("ytdpi --diagnose: проверка сети (синтетический TLS ClientHello, несколько КБ трафика)\n");

    // [1] DNS
    say(&format!("[1] DNS для {target}"));
    let sys = v4_first(system_lookup(target).await.unwrap_or_default());
    say(&format!("    системный DNS : {}", fmt_ips(&sys)));
    let mut pub_ips: Vec<IpAddr> = vec![];
    for (s, r) in public_lookup(&public, target).await {
        match r {
            Some(v) => {
                say(&format!("    {:<14}: {}", s.ip(), fmt_ips(&v)));
                pub_ips.extend(v);
            }
            None => say(&format!("    {:<14}: нет ответа (UDP/53 до публичных DNS режется или нет сети)", s.ip())),
        }
    }
    if sys.iter().any(|ip| is_bogon(*ip)) {
        say("    ! системный DNS отдаёт подставной адрес: используйте --dns 8.8.8.8,1.1.1.1 (или ytplay --mobile)");
    } else if sys.is_empty() && pub_ips.is_empty() {
        say("    ! имя не разрешается ни одним способом");
    }
    let mut tgt_ips = if sys.iter().any(|ip| !is_bogon(*ip)) { sys.clone() } else { pub_ips.clone() };
    tgt_ips.retain(|ip| !is_bogon(*ip));
    let tgt_ips = v4_first(tgt_ips);

    // [2] контрольные сайты: не Google, не из белых списков
    say("\n[2] Контрольный сайт (не Google): есть ли вообще выход наружу");
    let mut ctrl: Option<(&str, SocketAddr)> = None;
    for host in ["www.microsoft.com", "www.apple.com", "www.cloudflare.com"] {
        let mut ips = v4_first(system_lookup(host).await.unwrap_or_default());
        ips.retain(|ip| !is_bogon(*ip));
        if ips.is_empty() {
            for (_, r) in public_lookup(&public[..1], host).await {
                ips = r.unwrap_or_default();
            }
        }
        let Some(ip) = ips.first().copied() else {
            say(&format!("    {host}: имя не разрешилось"));
            continue;
        };
        let addr = SocketAddr::new(ip, 443);
        match tcp_probe(addr).await {
            Ok(ms) => {
                say(&format!("    {host} ({ip}): TCP ок, {ms} мс"));
                ctrl = Some((host, addr));
                break;
            }
            Err(e) => say(&format!("    {host} ({ip}): {e}")),
        }
    }

    // [3] TCP до YouTube
    say(&format!("\n[3] TCP до {target}:443"));
    let mut tgt: Option<SocketAddr> = None;
    let cand: Vec<IpAddr> = tgt_ips
        .iter()
        .filter(|ip| ip.is_ipv4())
        .take(2)
        .chain(tgt_ips.iter().filter(|ip| ip.is_ipv6()).take(1))
        .copied()
        .collect();
    for ip in &cand {
        let addr = SocketAddr::new(*ip, 443);
        match tcp_probe(addr).await {
            Ok(ms) => {
                say(&format!("    {ip}: ок, {ms} мс"));
                tgt.get_or_insert(addr);
            }
            Err(e) => say(&format!("    {ip}: {e}")),
        }
    }
    if cand.is_empty() {
        say("    нет адресов для проверки");
    }

    // [4] TLS
    say("\n[4] TLS-рукопожатие (кто и как его режет)");
    let none = STRATEGIES.last().unwrap();
    let mut neutral = None;
    let mut yt_on_ctrl = None;
    if let Some((host, addr)) = ctrl {
        let o = tls_probe(addr, host, none).await;
        say(&format!("    контрольный сайт, его SNI                : {}", o.text()));
        let o = tls_probe(addr, target, none).await;
        say(&format!("    контрольный сайт, SNI {target:<16}: {}", o.text()));
        yt_on_ctrl = Some(o);
    }
    let mut strategies = vec![];
    if let Some(addr) = tgt {
        let o = tls_probe(addr, "www.google.com", none).await;
        say(&format!("    адрес YouTube, нейтральный SNI google.com: {}", o.text()));
        neutral = Some(o);
        say(&format!("    адрес YouTube, SNI {target}, по стратегиям:"));
        for st in STRATEGIES {
            let o = tls_probe(addr, target, st).await;
            let note = if st.case { "  (только проверка: в прокси не используется, ломает TLS)" } else { "" };
            say(&format!("      {:<26} {}{}", st.name, o.text(), note));
            strategies.push((st.name, o));
        }
    } else {
        say("    пропущено: нет TCP до адресов YouTube");
    }

    let dns_fake = sys.iter().chain(pub_ips.iter()).any(|ip| is_bogon(*ip));
    let f = Findings { dns_ok: !tgt_ips.is_empty(), dns_fake, ctrl_tcp: ctrl.is_some(), tgt_tcp: tgt.is_some(), neutral_on_tgt: neutral, yt_on_ctrl, strategies };
    say("\nВывод:");
    for l in verdict(&f) {
        say(&format!("  • {l}"));
    }
    say("\nОграничение: пробуется синтетический ClientHello (короче браузерного) и только до одного адреса;\nэто диагностика рукопожатия, а не замер скорости потока.");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(ctrl: bool, tgt: bool, none: Outcome, others: &[(&'static str, Outcome)], neutral: Option<Outcome>) -> Findings {
        let mut strategies = vec![("none", none)];
        strategies.extend(others.iter().cloned());
        Findings { dns_ok: true, dns_fake: false, ctrl_tcp: ctrl, tgt_tcp: tgt, neutral_on_tgt: neutral, yt_on_ctrl: None, strategies }
    }

    #[test]
    fn dns_problems_come_first() {
        let mut x = f(true, true, Outcome::Hello(1), &[], None);
        x.dns_ok = false;
        assert!(verdict(&x)[0].contains("не разрешается"));
        x.dns_fake = true;
        assert!(verdict(&x)[0].contains("подставной"));
    }

    #[test]
    fn offline_or_whitelist() {
        let v = verdict(&f(false, false, Outcome::Timeout, &[], None));
        assert!(v[0].contains("белых списков"));
    }

    #[test]
    fn ip_block() {
        let v = verdict(&f(true, false, Outcome::Timeout, &[], None));
        assert!(v[0].contains("по IP"));
    }

    #[test]
    fn strategies_win() {
        let v = verdict(&f(true, true, Outcome::Reset(30), &[("tlsrec-1", Outcome::Hello(80)), ("split-1", Outcome::Reset(20))], Some(Outcome::Hello(50))));
        assert!(v[0].contains("tlsrec-1") && !v[0].contains("split-1"));
    }

    #[test]
    fn case_strategies_do_not_count_as_a_bypass() {
        let v = verdict(&f(true, true, Outcome::Reset(30), &[("case", Outcome::Hello(80)), ("tlsrec-1", Outcome::Reset(20))], Some(Outcome::Hello(50))));
        assert!(!v[0].contains("case"), "{v:?}");
        assert!(v[0].contains("собирает"), "без рабочих обычных стратегий вывод про сборку потока: {v:?}");
    }

    #[test]
    fn dpi_reassembles() {
        let v = verdict(&f(true, true, Outcome::Reset(30), &[("tlsrec-1", Outcome::Reset(20))], Some(Outcome::Hello(50))));
        assert!(v[0].contains("собирает"));
    }

    #[test]
    fn ip_level_filtering_even_with_neutral_sni() {
        let v = verdict(&f(true, true, Outcome::Timeout, &[("tlsrec-1", Outcome::Timeout)], Some(Outcome::Timeout)));
        assert!(v[0].contains("нейтральный SNI"));
    }

    #[test]
    fn no_dpi_on_handshake() {
        let v = verdict(&f(true, true, Outcome::Hello(40), &[], Some(Outcome::Hello(40))));
        assert!(v[0].contains("без обхода"));
    }

    #[test]
    fn alert_counts_as_passed() {
        assert!(Outcome::Alert(40, 10).passed());
        assert!(!Outcome::Reset(10).passed());
    }
}
