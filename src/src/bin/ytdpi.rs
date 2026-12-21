use std::process::exit;
use ytdpi::{apply_flag, diag, run, Config, STRATEGIES};

fn usage(code: i32) -> ! {
    eprintln!(
        "ytdpi — локальный прокси, обходящий DPI только для выбранных доменов.\n\
         Сам перебирает стратегии, пока сервер не ответит, и запоминает сработавшую.\n\n\
         \x20 --listen ADDR       адрес прокси (по умолчанию 127.0.0.1:18080)\n\
         \x20 --hosts a.com,b.com заменить список доменов (по умолчанию YouTube)\n\
         \x20 --add-hosts a.com   добавить домены к списку\n\
         \x20 --all               обходить все домены\n\
         \x20 --ports 443,8443    порты, к которым применять обход\n\
         \x20 --strategy ИМЯ      одна фиксированная стратегия, без перебора\n\
         \x20 --allow-case        разрешить стратегии case* в автоподборе (по умолчанию нет: они меняют\n\
         \x20                     регистр SNI, и браузер/плеер после этого не может завершить TLS)\n\
         \x20 --list-strategies   показать стратегии и выйти\n\
         \x20 --probe-ms N        сколько ждать ответ сервера (по умолчанию 1500)\n\
         \x20 --delay-ms N        пауза между TCP-сегментами (по умолчанию 10)\n\
         \x20 --mobile            профиль для мобильных сетей: проба 3000 мс, стратегии внахлёст,\n\
         \x20                     DNS 8.8.8.8/1.1.1.1, TCP keepalive (явные флаги важнее профиля)\n\
         \x20 --hedge-ms N        запускать следующую стратегию через N мс, не дожидаясь таймаута\n\
         \x20 --budget-ms N       сколько времени запускать стратегии для одного соединения\n\
         \x20 --dns IP[,IP]       свои DNS-серверы по UDP (system — системный)\n\
         \x20 --ipv4-only         не использовать IPv6\n\
         \x20 --sni               режим роутера: если в CONNECT пришёл IP, домен берётся из SNI\n\
         \x20                     в ClientHello (обход только для доменов из списка)\n\
         \x20 --mark N            SO_MARK исходящих соединений (Linux; для xkeen — 255)\n\
         \x20 --fallback IP:PORT  запасной SOCKS5-прокси (локальный вход Xray → туннель): если обход\n\
         \x20                     для узла не сработал, соединение идёт через него\n\
         \x20 --fallback-auth ЛОГИН:ПАРОЛЬ  логин и пароль запасного SOCKS5-прокси (RFC 1929)\n\
         \x20 --proxy-auth ЛОГИН:ПАРОЛЬ     требовать Proxy-Authorization: Basic на входе (иначе 407)\n\
         \x20 --connect-ms N      сколько ждать TCP-соединение до узла (по умолчанию 10000; в режиме --sni с\n\
         \x20                     запасным путём 4000); не установилось, значит запасной путь, а не 502\n\
         \x20 --dead-ttl-s N      сколько секунд помнить «глухой» узел (по умолчанию 600, 0 — не помнить);\n\
         \x20                     в режиме --sni проба 1000 мс, внахлёст 200–250 мс, бюджет 2–4 с\n\
         \x20 --dead-max-s N      верхняя граница срока: с каждой неудачей подряд срок удваивается (по умолчанию\n\
         \x20                     21600 = 6 часов); успех сбрасывает серию\n\
         \x20 --dead-file ФАЙЛ    где хранить «глухие» узлы между перезапусками\n\
         \x20 --diagnose          проверить сеть пошагово (DNS, TCP, TLS) и сказать, что ломается\n\
         \x20 --state ФАЙЛ        где хранить сработавшие стратегии\n\
         \x20 -v                  подробный лог"
    );
    exit(code)
}

// 2 рабочих потока: на роутере хватает, а память дороже
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let mut cfg = Config::default();
    let mut diagnose = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => usage(0),
            "--diagnose" => diagnose = true,
            "--list-strategies" => {
                for (i, s) in STRATEGIES.iter().enumerate() {
                    let note = if s.case { "   (только вручную: --strategy; в автоподборе не участвует)" } else { "" };
                    println!("{:>2}. {}{}", i + 1, s.name, note);
                }
                return;
            }
            _ => match apply_flag(&mut cfg, &a, &mut args) {
                Ok(true) => {}
                Ok(false) => usage(2),
                Err(e) => {
                    eprintln!("{e}");
                    exit(2)
                }
            },
        }
    }
    if diagnose {
        exit(diag::run(&cfg).await);
    }
    if let Err(e) = run(cfg).await {
        eprintln!("ошибка: {e}");
        exit(1);
    }
}
