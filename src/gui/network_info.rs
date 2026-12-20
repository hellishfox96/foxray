use super::{with_app, AppWindow, LogKind, RowDetail};
use serde::Deserialize;
use serde_json::Value;
use slint::{ComponentHandle, Image, Model, ModelRc, VecModel, Weak};
use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, Cursor, Read};
use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(super) type Check = Arc<AtomicBool>;

const NOT_CHECKED: &str = "—";
const CHECKING: &str = "Проверяем…";
const UNAVAILABLE: &str = "Сервис недоступен или вернул ошибку";
const PUBLIC_IP_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_ATTEMPTS: u8 = 10;
const RETRY_DELAY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Attempt {
    number: u8,
    ip: bool,
    dns: bool,
}

impl Attempt {
    const FIRST: Self = Self {
        number: 1,
        ip: true,
        dns: true,
    };

    fn retry(self, ip_failed: bool, dns_failed: bool) -> Option<Self> {
        let ip = self.ip && ip_failed;
        let dns = self.dns && dns_failed;
        (self.number < MAX_ATTEMPTS && (ip || dns)).then_some(Self {
            number: self.number + 1,
            ip,
            dns,
        })
    }
}

fn ipleak_agent(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout_connect(timeout)
        .timeout(timeout)
        .build()
}

pub(super) fn refresh_internal_ip(ui: &AppWindow) {
    let address = match ui.get_state() {
        2 => foxray::config::TUN_ADDR4
            .split('/')
            .next()
            .map(str::to_owned),
        1 => None,
        _ if ui.get_restart_guard_active() => None,
        _ => local_ip().map(|ip| ip.to_string()),
    };
    ui.set_internal_ip(address.unwrap_or_else(|| "—".into()).into());
}

fn local_ip() -> Option<IpAddr> {
    // Connecting a UDP socket selects a source address without sending a datagram.
    [
        ("0.0.0.0:0", "1.1.1.1:443"),
        ("[::]:0", "[2606:4700:4700::1111]:443"),
    ]
    .into_iter()
    .find_map(|(bind, target)| {
        let socket = UdpSocket::bind(bind).ok()?;
        socket.connect(target).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
    })
}

pub(super) fn cancel() {
    if let Some(check) = with_app(|app| app.network_check.take()) {
        check.store(true, Ordering::Relaxed);
    }
}

pub(super) fn reset(ui: &AppWindow) {
    cancel();
    ui.set_network_busy(false);
    ui.set_public_ip(NOT_CHECKED.into());
    ui.set_public_ip_flag(Image::default());
    ui.set_dns_status(NOT_CHECKED.into());
    ui.set_detected_dns(ModelRc::default());
}

pub(super) fn start(ui: &AppWindow) {
    if ui.get_network_busy() || ui.get_state() == 1 || ui.get_restart_guard_active() {
        return;
    }
    // Ручное обновление отменяет в том числе отложенную попытку.
    cancel();
    let check = Check::default();
    with_app(|app| app.network_check = Some(check.clone()));
    run_attempt(ui, check, Attempt::FIRST);
}

fn run_attempt(ui: &AppWindow, check: Check, attempt: Attempt) {
    if check.load(Ordering::Relaxed) || ui.get_state() == 1 || ui.get_restart_guard_active() {
        return;
    }
    refresh_internal_ip(ui);
    ui.set_network_busy(true);
    if attempt.ip {
        ui.set_public_ip(CHECKING.into());
        ui.set_public_ip_flag(Image::default());
    }
    if attempt.dns {
        ui.set_dns_status(CHECKING.into());
        ui.set_detected_dns(ModelRc::default());
    }
    let connection = if ui.get_state() == 2 {
        "с VPN"
    } else {
        "без VPN"
    };

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        if check.load(Ordering::Relaxed) {
            return;
        }

        let next = std::thread::scope(|scope| {
            // Медленный ответ о внешнем IP не должен задерживать обнаружение DNS.
            let public_weak = weak.clone();
            let public_check = check.clone();
            let ip = attempt.ip.then(|| {
                scope.spawn(move || check_public_ip(&public_weak, public_check, connection))
            });
            let dns_failed = attempt.dns && {
                let agent = ipleak_agent(DNS_TIMEOUT);
                let addresses = check_dns(&agent, &check, &weak, connection);
                if let Some(addresses) = &addresses {
                    lookup_dns_locations(&agent, &check, &weak, addresses);
                }
                addresses.is_none()
            };
            attempt.retry(
                ip.is_some_and(|job| !job.join().unwrap_or(false)),
                dns_failed,
            )
        });
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if !check.load(Ordering::Relaxed) {
                ui.set_network_busy(false);
                if let Some(next) = next {
                    let weak = ui.as_weak();
                    slint::Timer::single_shot(RETRY_DELAY, move || {
                        if let Some(ui) = weak.upgrade() {
                            run_attempt(&ui, check, next);
                        }
                    });
                } else {
                    with_app(|app| app.network_check = None);
                }
            }
        });
    });
}

fn check_public_ip(weak: &Weak<AppWindow>, check: Check, connection: &'static str) -> bool {
    if check.load(Ordering::Relaxed) {
        return false;
    }
    let public = get_json::<PublicIp>(&ipleak_agent(PUBLIC_IP_TIMEOUT), "https://ipleak.net/json/");
    let success = public.is_ok();
    let _ = weak.upgrade_in_event_loop(move |ui| {
        if check.load(Ordering::Relaxed) {
            return;
        }
        match public {
            Ok(public) => {
                with_app(|app| if app.conn_state == 2 { app.history.ip(public.ip.to_string()); });
                ui.set_public_ip(public.ip.to_string().into());
                ui.set_public_ip_flag(
                    public
                        .country_code
                        .as_deref()
                        .and_then(country_flag)
                        .unwrap_or_default(),
                );
            }
            Err(reason) => {
                ui.set_public_ip(UNAVAILABLE.into());
                log_failure("Внешний IP", connection, reason);
            }
        }
    });
    success
}

fn check_dns(
    agent: &ureq::Agent,
    check: &Check,
    weak: &Weak<AppWindow>,
    connection: &'static str,
) -> Option<Vec<IpAddr>> {
    let dns = detect_dns(agent, check);
    let addresses = dns.as_ref().ok().cloned();
    let check = check.clone();
    let _ = weak.upgrade_in_event_loop(move |ui| {
        if check.load(Ordering::Relaxed) {
            return;
        }
        match dns {
            Err(reason) => {
                ui.set_dns_status(UNAVAILABLE.into());
                log_failure("Обнаружение DNS", connection, reason);
            }
            Ok(addresses) if addresses.is_empty() => {
                ui.set_dns_status("Резолверы не обнаружены".into());
            }
            Ok(addresses) => {
                ui.set_dns_status("".into());
                let rows: Vec<RowDetail> = addresses
                    .into_iter()
                    .map(|ip| RowDetail {
                        value: ip.to_string().into(),
                        caption: "".into(),
                    })
                    .collect();
                ui.set_detected_dns(ModelRc::new(VecModel::from(rows)));
            }
        }
    });
    addresses
}

fn log_failure(stage: &str, connection: &str, reason: String) {
    with_app(|app| {
        app.log.system(
            LogKind::Error,
            "Сеть",
            format!("{stage} ({connection}) — IPLeak: {reason}"),
        );
    });
}

#[derive(Deserialize)]
struct PublicIp {
    ip: IpAddr,
    country_code: Option<String>,
}

pub(super) fn country_flag(code: &str) -> Option<Image> {
    if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    // @tabler/flags 0.1.1, rounded variant. The archive contains the MIT notice.
    let archive = Cursor::new(include_bytes!("../../ui/tabler-flags.zip"));
    let mut flags = zip::ZipArchive::new(archive).ok()?;
    let mut svg = Vec::new();
    flags
        .by_name(&format!("{}.svg", code.to_ascii_uppercase()))
        .ok()?
        .read_to_end(&mut svg)
        .ok()?;
    Image::load_from_svg_data(&svg).ok()
}

fn request_error(error: ureq::Error) -> String {
    let transport = match error {
        ureq::Error::Status(code, _) => return format!("HTTP {code}"),
        ureq::Error::Transport(transport) => transport,
    };
    let mut source = transport.source();
    while let Some(error) = source {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
        {
            return "истекло время ожидания ответа".into();
        }
        source = error.source();
    }
    let reason = match transport.kind() {
        ureq::ErrorKind::Dns => "не удалось разрешить имя сервера",
        _ if transport
            .message()
            .is_some_and(|message| message.starts_with("tls ")) =>
        {
            "ошибка TLS"
        }
        ureq::ErrorKind::ConnectionFailed => "не удалось подключиться к серверу",
        ureq::ErrorKind::BadStatus | ureq::ErrorKind::BadHeader => "некорректный HTTP-ответ",
        ureq::ErrorKind::Io => "соединение прервалось",
        _ => return format!("ошибка запроса ({})", transport.kind()),
    };
    transport
        .source()
        .map_or_else(|| reason.into(), |error| format!("{reason} ({error})"))
}

fn get_json<T: serde::de::DeserializeOwned>(agent: &ureq::Agent, url: &str) -> Result<T, String> {
    let response = agent.get(url).call().map_err(request_error)?;
    let status = response.status();
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    let mut body = Vec::new();
    response
        .into_reader()
        .take(256 * 1024)
        .read_to_end(&mut body)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                "истекло время ожидания при чтении ответа".into()
            } else {
                format!("не удалось прочитать ответ ({error})")
            }
        })?;
    serde_json::from_slice(&body).map_err(|error| format!("неожиданный ответ сервиса ({error})"))
}

fn detect_dns(agent: &ureq::Agent, check: &AtomicBool) -> Result<Vec<IpAddr>, String> {
    use std::fmt::Write;
    let mut random = [0u8; 20];
    getrandom::fill(&mut random).map_err(|e| format!("не удалось создать сеанс проверки ({e})"))?;
    let mut session = String::with_capacity(40);
    for byte in random {
        write!(session, "{byte:02x}").expect("writing to a String cannot fail");
    }

    // Each hostname triggers a fresh system DNS lookup in the same IPLeak session.
    let mut addresses = BTreeSet::new();
    let mut replied = false;
    let mut failures = BTreeSet::new();
    for label in 0..4 {
        if check.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }
        let url = format!("https://{session}-{label:012x}.ipleak.net/dnsdetection/");
        match get_json::<Value>(agent, &url) {
            Ok(response) => {
                if collect_dns(&response, &mut addresses) {
                    replied = true;
                } else {
                    failures.insert("неожиданный формат списка DNS".into());
                }
            }
            Err(reason) => {
                failures.insert(reason);
            }
        }
    }
    if replied {
        Ok(addresses.into_iter().collect())
    } else {
        Err(failures.into_iter().collect::<Vec<_>>().join(" · "))
    }
}

#[derive(Deserialize)]
struct IpLocation {
    country_name: Option<String>,
    city_name: Option<String>,
    region_name: Option<String>,
}

impl IpLocation {
    fn display(&self) -> String {
        fn name(value: &Option<String>) -> Option<&str> {
            value
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty() && *name != "-")
        }

        let country = name(&self.country_name);
        let locality = name(&self.city_name).or_else(|| name(&self.region_name));
        match (country, locality) {
            (Some(country), Some(locality)) if country != locality => {
                format!("{country} · {locality}")
            }
            (Some(name), _) | (_, Some(name)) => name.to_owned(),
            (None, None) => String::new(),
        }
    }
}

fn lookup_dns_locations(
    agent: &ureq::Agent,
    check: &Check,
    weak: &Weak<AppWindow>,
    addresses: &[IpAddr],
) {
    const CONCURRENT_LOOKUPS: usize = 4;
    for (batch, addresses) in addresses.chunks(CONCURRENT_LOOKUPS).enumerate() {
        if check.load(Ordering::Relaxed) {
            break;
        }
        std::thread::scope(|scope| {
            for (offset, ip) in addresses.iter().copied().enumerate() {
                let check = check.clone();
                let weak = weak.clone();
                scope.spawn(move || {
                    if check.load(Ordering::Relaxed) {
                        return;
                    }
                    let url = format!("https://ipleak.net/json/{ip}");
                    let Ok(location) = get_json::<IpLocation>(agent, &url) else {
                        return;
                    };
                    let caption = location.display();
                    if caption.is_empty() {
                        return;
                    }
                    let index = batch * CONCURRENT_LOOKUPS + offset;
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        if !check.load(Ordering::Relaxed) {
                            ui.get_detected_dns().set_row_data(
                                index,
                                RowDetail {
                                    value: ip.to_string().into(),
                                    caption: caption.into(),
                                },
                            );
                        }
                    });
                });
            }
        });
    }
}

fn collect_dns(response: &Value, addresses: &mut BTreeSet<IpAddr>) -> bool {
    match response.get("ip") {
        Some(Value::Object(entries)) => {
            addresses.extend(entries.keys().filter_map(|ip| ip.parse::<IpAddr>().ok()));
            true
        }
        Some(Value::Array(entries)) => entries.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn retry_only_failed_checks_and_stop_after_ten_attempts() {
        let first = super::Attempt::FIRST;
        assert_eq!(super::RETRY_DELAY.as_secs(), 60);
        assert!(first.retry(false, false).is_none());
        let ip = first.retry(true, false).unwrap();
        assert!(ip.ip && !ip.dns);
        assert!(ip.retry(false, true).is_none());
        let dns = first.retry(false, true).unwrap();
        assert!(!dns.ip && dns.dns);
        let mut current = first;
        for n in 2..=10 {
            current = current.retry(true, true).unwrap();
            assert_eq!(current.number, n);
        }
        assert!(current.retry(true, true).is_none());
    }
    use super::*;
    use serde_json::json;

    #[test]
    fn request_error_distinguishes_timeout_and_http_status() {
        let error = io::Error::new(io::ErrorKind::TimedOut, "request deadline");
        assert_eq!(request_error(error.into()), "истекло время ожидания ответа");

        let response = ureq::Response::new(503, "Service Unavailable", "server detail").unwrap();
        assert_eq!(
            request_error(ureq::Error::Status(503, response)),
            "HTTP 503"
        );
    }

    #[test]
    fn dns_location_prefers_city_and_falls_back_to_region() {
        let location = |city, region| {
            serde_json::from_value::<IpLocation>(json!({
                "country_name": "Germany",
                "city_name": city,
                "region_name": region,
            }))
            .unwrap()
            .display()
        };
        assert_eq!(
            location(Some("Frankfurt"), Some("Hesse")),
            "Germany · Frankfurt"
        );
        assert_eq!(location(None, Some("Hesse")), "Germany · Hesse");
        assert_eq!(location(Some("-"), None), "Germany");
        assert!(serde_json::from_value::<IpLocation>(json!({}))
            .unwrap()
            .display()
            .is_empty());
    }

    #[test]
    fn dns_responses_merge_addresses_and_accept_empty_sessions() {
        let mut addresses = BTreeSet::new();
        assert!(collect_dns(&json!({"ip": []}), &mut addresses));
        assert!(addresses.is_empty());
        assert!(!collect_dns(
            &json!({"error": "unavailable"}),
            &mut addresses
        ));
        assert!(collect_dns(
            &json!({"ip": {"192.0.2.1": 1, "bad": 0}}),
            &mut addresses
        ));
        assert!(collect_dns(
            &json!({"ip": {"192.0.2.1": 2, "2001:db8::1": 1}}),
            &mut addresses
        ));
        assert_eq!(
            addresses,
            BTreeSet::from(["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()])
        );
    }
}
