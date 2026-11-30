//! ytplay — проигрыватель YouTube: запускает mpv (через yt-dlp), а весь его
//! сетевой трафик пускает через встроенный движок ytdpi с автоподбором стратегий.

use std::{
    env,
    io::{self, Write},
    path::PathBuf,
    process::exit,
};
use tokio::process::Command;
use ytdpi::{apply_flag, start, Config};

fn usage() -> ! {
    eprintln!(
        "ytplay [опции] <ссылка | поисковый запрос>\n\n\
         \x20 --quality N    максимальная высота кадра (по умолчанию 1080)\n\
         \x20 --mpv ПУТЬ     путь к mpv(.exe); по умолчанию рядом с ytplay или в PATH\n\
         \x20 --ytdlp ПУТЬ   путь к yt-dlp(.exe); по умолчанию рядом с ytplay или в PATH\n\
         \x20 -- ...         всё, что после --, передаётся в mpv как есть\n\n\
         Настройки обхода те же, что у ytdpi: --hosts, --add-hosts, --all, --strategy,\n\
         --probe-ms, --state, -v. Для мобильных сетей добавьте --mobile (см. ytdpi --help).\n\
         Без ссылки программа спросит её сама."
    );
    exit(2)
}

fn find_tool(name: &str, explicit: Option<&PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.clone());
    }
    let file = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    if let Some(dir) = env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        let p = dir.join(&file);
        if p.is_file() {
            return Some(p);
        }
    }
    let paths = env::var_os("PATH")?;
    env::split_paths(&paths).map(|d| d.join(&file)).find(|p| p.is_file())
}

#[tokio::main]
async fn main() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".into(); // любой свободный порт
    let (mut mpv, mut ytdlp, mut quality) = (None::<PathBuf>, None::<PathBuf>, 1080u32);
    let mut words: Vec<String> = vec![];
    let mut extra: Vec<String> = vec![];

    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => usage(),
            "--mpv" => mpv = args.next().map(PathBuf::from),
            "--ytdlp" => ytdlp = args.next().map(PathBuf::from),
            "--quality" => {
                quality = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())
            }
            "--" => extra.extend(args.by_ref()),
            s if s.starts_with('-') => match apply_flag(&mut cfg, s, &mut args) {
                Ok(true) => {}
                Ok(false) => usage(),
                Err(e) => {
                    eprintln!("{e}");
                    exit(2)
                }
            },
            _ => words.push(a.clone()),
        }
    }

    // где хранить запомненные стратегии
    if cfg.state_file.is_none() {
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")));
        // у мобильного режима свой файл, чтобы победители с проводной сети не мешали
        let file = if cfg.mobile { "strategy-mobile.txt" } else { "strategy.txt" };
        cfg.state_file = base.map(|b| b.join("ytplay").join(file));
    }

    if words.is_empty() {
        print!("Ссылка на видео или поисковый запрос: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        words.push(line.trim().to_string());
    }
    let text = words.join(" ").trim().to_string();
    if text.is_empty() {
        usage();
    }
    let target = if text.starts_with("http://") || text.starts_with("https://") {
        text
    } else {
        format!("ytdl://ytsearch:{text}")
    };

    let Some(mpv) = find_tool("mpv", mpv.as_ref()) else {
        eprintln!(
            "Не найден mpv. Скачайте его с https://mpv.io/installation/ и положите mpv.exe \
             рядом с ytplay.exe (или добавьте в PATH). Укажите --mpv ПУТЬ, если он лежит в другом месте."
        );
        exit(1);
    };
    let ytdlp = find_tool("yt-dlp", ytdlp.as_ref());
    if ytdlp.is_none() {
        eprintln!(
            "Предупреждение: yt-dlp не найден рядом с ytplay и в PATH. Скачайте yt-dlp.exe \
             (github.com/yt-dlp/yt-dlp/releases) и положите рядом с ytplay.exe."
        );
    }

    let mobile = cfg.mobile;
    let addr = match start(cfg).await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Не удалось запустить прокси ytdpi: {e}");
            exit(1);
        }
    };
    let proxy = format!("http://{addr}");
    eprintln!("ytplay: обход DPI слушает {proxy}, запускаю {}", mpv.display());

    let mut cmd = Command::new(&mpv);
    cmd.arg("--ytdl=yes")
        .arg(format!("--ytdl-format=bestvideo[height<=?{quality}]+bestaudio/best"))
        .arg(format!("--ytdl-raw-options=proxy=[{proxy}]"));
    if let Some(y) = &ytdlp {
        cmd.arg(format!("--script-opts=ytdl_hook-ytdl_path={}", y.display()));
    }
    if mobile {
        cmd.arg("--cache-secs=60"); // буфер побольше: на мобильной сети скорость скачет
    }
    cmd.args(&extra).arg(&target);
    // ffmpeg (внутри mpv) и yt-dlp берут прокси из переменных окружения
    for k in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
        cmd.env(k, &proxy);
    }
    cmd.env("NO_PROXY", "127.0.0.1,localhost").env("no_proxy", "127.0.0.1,localhost");

    match cmd.status().await {
        Ok(st) => exit(st.code().unwrap_or(0)),
        Err(e) => {
            eprintln!("Не удалось запустить {}: {e}", mpv.display());
            exit(1);
        }
    }
}
