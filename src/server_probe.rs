//! Измерение задержки HTTPS-запроса через конкретный профиль sing-box.

use crate::{config, Profile};
use serde_json::json;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const REAL_PING_URL: &str = "https://www.google.com/generate_204";
const REAL_PING_TIMEOUT: Duration = Duration::from_secs(5);
const CONCURRENT_TESTS: usize = 8;

struct Core(Child);

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Один временный процесс для всего списка. Конфигурация с паролями передаётся через stdin.
pub fn batch(
    singbox: &Path,
    profiles: &[Profile],
    report: impl Fn(usize, Option<u32>) + Sync,
) -> Result<(), String> {
    let mut errors=Vec::new();
    for xray in [false, true] {
        let selected: Vec<_> = profiles.iter().enumerate().filter(|(_,p)| crate::xray::enabled(p)==xray).collect();
        if selected.is_empty() {continue;}
        let group: Vec<_> = selected.iter().map(|(_,p)| (*p).clone()).collect();
        let result=with_proxies(singbox, &group, |proxy_ports, secret| {
        for (batch, ports) in proxy_ports.chunks(CONCURRENT_TESTS).enumerate() {
            std::thread::scope(|scope| {
                for (offset, &port) in ports.iter().enumerate() {
                    let report = &report;
                    let index = batch * CONCURRENT_TESTS + offset;
                    let original_index=selected[index].0;
                    scope.spawn(move || report(original_index, real_ping(port, secret)));
                }
            });
        }
        });
        if let Err(e)=result {errors.push(e);for (index,_) in selected {report(index,None);} }
    }
    if errors.is_empty(){Ok(())}else{Err(errors.join("; "))}
}

/// Shared lifetime-managed, authenticated loopback probes. No system routes.
pub(crate) fn with_proxies<R>(
    singbox: &Path,
    profiles: &[Profile],
    run: impl FnOnce(&[u16], &str) -> R,
) -> Result<R, String> {
    if profiles.iter().any(crate::xray::enabled) {
        if !profiles.iter().all(crate::xray::enabled) {return Err("Mixed probe backends".into());}
        let exe=singbox.parent().and_then(crate::xray::path).ok_or("Не найдено ядро Xray")?;
        let session=crate::xray::start(&exe,profiles)?;
        return Ok(run(&session.ports,&session.secret));
    }
    let listeners = (0..=profiles.len())
        .map(|_| TcpListener::bind(("127.0.0.1", 0)))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("Не удалось выделить порты для проверки — {e}"))?;
    let ports = listeners
        .iter()
        .map(|listener| listener.local_addr().map(|addr| addr.port()))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("Не удалось получить порты проверки — {e}"))?;
    let (api_port, proxy_ports) = ports.split_first().unwrap();
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|e| format!("Не удалось создать ключ проверки — {e}"))?;
    let secret = format!("{:032x}", u128::from_ne_bytes(random));
    let auth = format!("Bearer {secret}");
    let outbounds: Vec<_> = profiles
        .iter()
        .enumerate()
        .map(|(i, profile)| {
            let mut outbound = config::outbound(profile);
            outbound["tag"] = json!(format!("probe-{i}"));
            outbound
        })
        .collect();
    let inbounds: Vec<_> = proxy_ports
        .iter()
        .enumerate()
        .map(|(i, port)| {
            json!({
                "type": "mixed",
                "tag": format!("in-{i}"),
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{ "username": "foxray", "password": secret }]
            })
        })
        .collect();
    let routes: Vec<_> = profiles
        .iter()
        .enumerate()
        .map(|(i, _)| {
            json!({
                "inbound": [format!("in-{i}")],
                "action": "route",
                "outbound": format!("probe-{i}")
            })
        })
        .collect();
    let config = json!({
        "log": { "disabled": true },
        "dns": { "servers": [{ "type": "local", "tag": "system" }], "final": "system" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": { "auto_detect_interface": true, "default_domain_resolver": "system", "rules": routes },
        "experimental": {
            "clash_api": { "external_controller": format!("127.0.0.1:{api_port}"), "secret": secret }
        }
    });

    let mut cmd = Command::new(singbox);
    cmd.args(["run", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::sys::hide_window(&mut cmd);
    #[cfg(target_os = "linux")]
    stop_with_parent(&mut cmd);
    let mut core = Core(
        cmd.spawn()
            .map_err(|e| format!("Не удалось запустить тестовый sing-box — {e}"))?,
    );
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if !crate::winjob::bind(core.0.as_raw_handle() as _) {
            return Err("Не удалось привязать тестовый sing-box к Foxray".into());
        }
    }
    drop(listeners); // Держим порты до момента передачи конфигурации дочернему процессу.
    core.0
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .map_err(|e| format!("Не удалось передать конфигурацию проверки — {e}"))?;

    let agent = agent();
    let version = format!("http://127.0.0.1:{api_port}/version");
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match core.0.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => return Err(format!("Тестовый sing-box завершился — {status}")),
            Err(e) => {
                return Err(format!(
                    "Не удалось проверить состояние тестового sing-box — {e}"
                ))
            }
        }
        if agent
            .get(&version)
            .set("Authorization", &auth)
            .timeout(Duration::from_millis(250))
            .call()
            .is_ok()
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err("API тестового sing-box не ответил".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    Ok(run(proxy_ports, &secret))
}

fn real_ping(port: u16, secret: &str) -> Option<u32> {
    let proxy = reqwest::Proxy::all(format!("socks5h://foxray:{secret}@127.0.0.1:{port}")).ok()?;
    let client = reqwest::blocking::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(REAL_PING_TIMEOUT)
        .build()
        .ok()?;
    let deadline = Instant::now() + REAL_PING_TIMEOUT;
    let first = measure_get(&client, deadline)?;
    std::thread::sleep(Duration::from_millis(100));
    let second = measure_get(&client, deadline)?;
    Some(first.min(second))
}

fn measure_get(client: &reqwest::blocking::Client, deadline: Instant) -> Option<u32> {
    let start = Instant::now();
    let remaining = deadline.checked_duration_since(start)?;
    let mut response = client.get(REAL_PING_URL).timeout(remaining).send().ok()?;
    io::copy(&mut response, &mut io::sink()).ok()?;
    Some((start.elapsed().as_millis() as u32).max(1))
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout_connect(Duration::from_millis(250))
        .build()
}

#[cfg(target_os = "linux")]
pub(crate) fn stop_with_parent(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id() as i32;
    unsafe {
        cmd.pre_exec(move || {
            // PR_SET_PDEATHSIG, SIGKILL. Повторная проверка закрывает гонку до prctl.
            unsafe extern "C" {
                fn prctl(option: i32, ...) -> i32;
                fn getppid() -> i32;
            }
            if prctl(1, 9usize, 0usize, 0usize, 0usize) != 0 {
                return Err(io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        });
    }
}
