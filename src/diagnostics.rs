//! Последовательная диагностика профиля. Не меняет рабочие маршруты и настройки.
use crate::{config, link::{Profile, Proto, Security}, server_probe};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const WAIT: i32 = 0;
pub const OK: i32 = 1;
pub const FAIL: i32 = 2;
pub const WARN: i32 = 3;
pub const SKIP: i32 = 4;
const REQUESTS: usize = 3;
const HTTPS_URL: &str = "https://www.google.com/generate_204";
const IP_URL: &str = "https://1.1.1.1/cdn-cgi/trace";

#[derive(Clone, Debug)]
pub struct Step {
    pub id: usize,
    pub title: String,
    pub detail: String,
    pub status: i32,
}
#[derive(Default, Debug)]
pub struct Outcome {
    pub fingerprint: Option<String>,
    pub default_dns: bool,
    pub message: String,
}

fn step(report: &mut impl FnMut(Step), id: usize, title: &str, detail: impl Into<String>, status: i32) {
    report(Step { id, title: title.into(), detail: detail.into(), status });
}
fn cancelled(cancel: &AtomicBool) -> bool { cancel.load(Ordering::Relaxed) }
fn pause(cancel: &AtomicBool, duration: Duration) {
    let end = Instant::now() + duration;
    while !cancelled(cancel) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn fingerprint(profile: &Profile) -> Option<&str> {
    match &profile.proto {
        Proto::Vless(v) => match &v.security {
            Security::Reality { fingerprint, .. } => Some(fingerprint),
            _ => None,
        },
        _ => None,
    }
}
pub fn set_fingerprint(profile: &mut Profile, value: &str) -> bool {
    if let Proto::Vless(v) = &mut profile.proto {
        if let Security::Reality { fingerprint, .. } = &mut v.security {
            *fingerprint = value.into();
            crate::xray::fingerprint_changed(profile,value);
            return true;
        }
    }
    false
}

fn tcp_probe(profile: &Profile) -> Result<u128, String> {
    let addresses: Vec<_> = (profile.server.as_str(), profile.port).to_socket_addrs()
        .map_err(|_| "Не удалось разрешить адрес сервера".to_string())?.take(4).collect();
    if addresses.is_empty() { return Err("Не найден IP сервера".into()); }
    for addr in addresses {
        let start = Instant::now();
        if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
            return Ok(start.elapsed().as_millis());
        }
    }
    Err("TCP-подключение не установлено".into())
}

fn dns_probe(addr: SocketAddr) -> bool {
    let Ok(s) = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
    if s.connect(addr).is_err() { return false; }
    let mut id = [0u8; 2];
    if getrandom::fill(&mut id).is_err() { return false; }
    let mut request = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    request.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    if s.send(&request).is_err() { return false; }
    let mut response = [0u8; 4096];
    match s.recv(&mut response) {
        Ok(n) if n >= 12 => response[..2] == id && response[2] & 0x80 != 0
            && response[3] & 0x0f == 0 && u16::from_be_bytes([response[6], response[7]]) > 0,
        _ => false,
    }
}

#[derive(Default, Debug)]
struct Samples {
    ip_ok: bool,
    ok: usize,
    attempted: usize,
}
impl Samples {
    fn stable(&self) -> bool { self.attempted == REQUESTS && self.ok == REQUESTS }
}

fn request(client: &reqwest::blocking::Client, url: &str, expected: u16) -> bool {
    // All credentials stay in the local per-probe SOCKS configuration.
    let Ok(response) = client.get(url).send() else { return false };
    response.status().as_u16() == expected
}
fn probe(
    singbox: &Path,
    profile: &Profile,
    cancel: &AtomicBool,
    progress: &mut impl FnMut(usize, usize, bool),
) -> Result<Samples, String> {
    server_probe::with_proxies(singbox, std::slice::from_ref(profile), |ports, secret| {
        let mut result = Samples::default();
        let proxy = reqwest::Proxy::all(format!("socks5h://foxray:{secret}@127.0.0.1:{}", ports[0]))
            .map_err(|_| "Не удалось создать локальный SOCKS".to_string())?;
        let client = reqwest::blocking::Client::builder().proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(6))
            .pool_max_idle_per_host(0)
            .build().map_err(|_| "Не удалось создать HTTPS-клиент".to_string())?;
        if cancelled(cancel) { return Ok(result); }
        result.ip_ok = request(&client, IP_URL, 200);
        progress(result.ok, result.attempted, result.ip_ok);
        for index in 0..REQUESTS {
            if cancelled(cancel) { break; }
            if index != 0 { pause(cancel, Duration::from_secs(2)); }
            if cancelled(cancel) { break; }
            result.attempted += 1;
            if request(&client, HTTPS_URL, 204) { result.ok += 1; }
            progress(result.ok, result.attempted, result.ip_ok);
        }
        Ok(result)
    })?
}

fn recommend_fingerprint(current: &Samples, alternative: &Samples) -> bool {
    current.attempted == REQUESTS && !current.stable() && alternative.stable()
}

pub fn run(
    singbox: &Path,
    profile: &Profile,
    custom_dns: Option<&str>,
    cancel: &AtomicBool,
    mut report: impl FnMut(Step),
) -> Outcome {
    let mut outcome = Outcome::default();
    let mut tcp_ok = true;
    if matches!(profile.proto, Proto::Vless(_)) {
        step(&mut report, 0, "Доступность сервера", "Проверка TCP-порта…", WAIT);
        match tcp_probe(profile) {
            Ok(ms) => step(&mut report, 0, "Доступность сервера", format!("TCP доступен, {ms} мс. Это ещё не проверка VPN."), OK),
            Err(error) => {
                tcp_ok = false;
                step(&mut report, 0, "Доступность сервера", error, FAIL);
            }
        }
    } else {
        step(&mut report, 0, "Доступность сервера", "UDP-транспорт: TCP-проверка неприменима", SKIP);
    }
    if cancelled(cancel) { return outcome; }
    if let Some(raw) = custom_dns {
        step(&mut report, 1, "Свой DNS", "Проверка настроенного резолвера…", WAIT);
        match config::parse_dns(raw) {
            Ok((ip, port)) if config::is_local_ip(ip) => {
                let ok = dns_probe(SocketAddr::new(ip, port));
                outcome.default_dns = !ok;
                let detail = if ok { "Локальный DNS отвечает на тестовый запрос" }
                    else { "Локальный DNS не ответил по UDP. В поездке попробуйте штатный DNS." };
                step(&mut report, 1, "Свой DNS", detail, if ok { OK } else { WARN });
            }
            Ok(_) => step(&mut report, 1, "Свой DNS", "Внешний DNS не проверяется напрямую в обход VPN", SKIP),
            Err(_) => {
                outcome.default_dns = true;
                step(&mut report, 1, "Свой DNS", "Некорректный адрес DNS. Можно вернуть штатные настройки.", FAIL);
            }
        }
    } else {
        step(&mut report, 1, "Свой DNS", "Используется DNS по умолчанию Foxray", OK);
    }
    if cancelled(cancel) { return outcome; }
    if !tcp_ok {
        step(&mut report, 2, "Проверка профиля", "TCP не установлен; полноценная проверка отложена", SKIP);
        outcome.message = "Проверьте доступность адреса или другую сеть. Ключ не проверен.".into();
        return outcome;
    }
    step(&mut report, 2, "HTTPS через VPN", "Запуск временного SOCKS, без системного TUN…", WAIT);
    let primary = probe(singbox, profile, cancel, &mut |ok, total, ip| {
        step(&mut report, 2, "HTTPS через VPN", format!("Контроль по IP: {}. HTTPS по имени: {ok}/{total}.", if ip { "успешен" } else { "не прошёл" }), WAIT);
    });
    let primary = match primary {
        Ok(value) => value,
        Err(_) => {
            step(&mut report, 2, "HTTPS через VPN", "Не удалось запустить временное ядро или HTTPS-клиент. Проверьте конфигурацию и версию.", FAIL);
            outcome.message = "Ошибка запуска диагностики; состояние сервера неизвестно.".into();
            return outcome;
        }
    };
    if cancelled(cancel) { return outcome; }
    let status = if primary.stable() { OK } else if primary.ok > 0 || primary.ip_ok { WARN } else { FAIL };
    step(&mut report, 2, "HTTPS через VPN", format!("По IP: {}. По имени: {}/{} успешных запросов.", if primary.ip_ok {"доступен"} else {"нет ответа"}, primary.ok, primary.attempted), status);
    if primary.ip_ok && !primary.stable() {
        step(&mut report, 3, "DNS и стабильность", "HTTPS по IP доступен, по имени нестабилен. Возможна проблема DNS или тестового адреса.", WARN);
    } else {
        step(&mut report, 3, "DNS и стабильность", "Проверен короткий SOCKS-тест; он не доказывает работу системного DNS.", SKIP);
    }
    if !primary.stable() && fingerprint(profile).is_some_and(|fp| fp != "firefox") {
        step(&mut report, 4, "TLS-отпечаток", "Пауза перед последовательной проверкой Firefox…", WAIT);
        pause(cancel, Duration::from_secs(6));
        if cancelled(cancel) { return outcome; }
        let mut alt = profile.clone();
        set_fingerprint(&mut alt, "firefox");
        let alternative = probe(singbox, &alt, cancel, &mut |ok, total, _| {
            step(&mut report, 4, "TLS-отпечаток", format!("Firefox: {ok}/{total} успешных запросов"), WAIT);
        });
        if cancelled(cancel) { return outcome; }
        match alternative {
            Ok(a) if recommend_fingerprint(&primary, &a) => {
                outcome.fingerprint = Some("firefox".into());
                step(&mut report, 4, "TLS-отпечаток", format!("Текущий: {}/{}; Firefox: {}/{}. Можно попробовать Firefox для этого профиля.", primary.ok, primary.attempted, a.ok, a.attempted), WARN);
            }
            Ok(a) => step(&mut report, 4, "TLS-отпечаток", format!("Firefox: {}/{}. Надёжного преимущества не обнаружено.", a.ok, a.attempted), WARN),
            Err(_) => step(&mut report, 4, "TLS-отпечаток", "Альтернативный профиль не запустился; причина неизвестна.", WARN),
        }
    } else {
        step(&mut report, 4, "TLS-отпечаток", if primary.stable() {"Текущий профиль прошёл короткий тест"} else {"Сравнение с Firefox неприменимо"}, SKIP);
    }
    step(&mut report, 5, "Системный VPN (TUN)", "Не запускается автоматически. Рабочие маршруты не изменены.", SKIP);
    outcome.message = if outcome.fingerprint.is_some() {
        "Альтернативный отпечаток прошёл проверку. Результат ограничен временем теста."
    } else if outcome.default_dns {
        "Проверьте действие «Штатный DNS». Сохранённый адрес останется для возврата."
    } else if primary.stable() {
        "Короткая проверка пройдена. Нестабильность могла не проявиться."
    } else {
        "HTTPS нестабилен; точную причину по клиентскому тесту установить нельзя."
    }.into();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recommends_only_completed_successful_alternative() {
        let failed = Samples { ip_ok: false, ok: 1, attempted: 3 };
        let good = Samples { ip_ok: true, ok: 3, attempted: 3 };
        assert!(recommend_fingerprint(&failed, &good));
        assert!(!recommend_fingerprint(&good, &good));
        assert!(!recommend_fingerprint(&failed, &Samples { ip_ok: true, ok: 1, attempted: 1 }));
        assert!(!recommend_fingerprint(&Samples { ip_ok: false, ok: 0, attempted: 1 }, &good));
    }
    #[test]
    fn local_dns_probe_validates_reply() {
        use std::net::UdpSocket;
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let addr=server.local_addr().unwrap();
        let thread=std::thread::spawn(move || {
            let mut b=[0u8;512];
            let (n,peer)=server.recv_from(&mut b).unwrap();
            assert!(n>=12);
            b[2]=0x81; b[3]=0x80; b[6]=0; b[7]=1;
            // Response with matching ID, question and one IPv4 answer.
            let mut response=b[..n].to_vec();
            response.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,1]);
            server.send_to(&response,peer).unwrap();
        });
        assert!(dns_probe(addr));
        thread.join().unwrap();
    }
    #[test]
    fn changes_only_reality_fingerprint_on_clone() {
        let p = crate::parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=example.com&pbk=x&fp=chrome#Example").unwrap();
        let mut alt = p.clone();
        assert!(set_fingerprint(&mut alt, "firefox"));
        assert_eq!(fingerprint(&p), Some("chrome"));
        assert_eq!(fingerprint(&alt), Some("firefox"));
        set_fingerprint(&mut alt, "chrome");
        assert_eq!(p, alt);
    }
}
