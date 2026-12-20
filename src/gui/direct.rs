//! Наблюдение за прямым трафиком. Никогда не выдаёт разрешений VPN.
use super::*;
use serde_json::{json, Value};

#[derive(Default)]
pub(super) struct State {
    pub runner: Option<Runner>,
    pub port: u16,
    pub failed: bool,
}

fn config(port: u16) -> Value {
    let settings = Settings::default();
    json!({
        "log": {"level":"info"},
        "inbounds": [{
            "type":"tun", "tag":"tun-in", "interface_name":"foxray-direct",
            "address":[foxray::config::TUN_ADDR4, "fdfe:dcba:9876::1/126"],
            "auto_route":true, "strict_route":false, "stack":settings.tun_stack,
            "dns_mode":"disabled", "route_exclude_address":foxray::config::LAN_RANGES
        }],
        "outbounds":[{"type":"direct", "tag":"direct"}],
        "route":{
            "auto_detect_interface":true, "find_process":true,
            "rules":[{"action":"sniff"}], "final":"direct"
        },
        "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{port}")}}
    })
}

pub(super) fn sync(ui: &AppWindow) {
    let wanted = with_app(|app| {
        app.settings.zapret_direct
            && app.settings.zapret_enabled
            && app.zap.winws.is_some()
            && app.runner.is_none()
            && !app.want_connected
            && app.restart_guard.is_none()
            && app.conn_state == 0
    });
    if !wanted {
        stop(ui);
        with_app(|app| app.direct.failed = false);
        return;
    }
    if with_app(|app| app.direct.runner.is_some() || app.direct.failed || app.upd.busy) {
        return;
    }
    if let Err(e) = start(ui) {
        failed(ui, e);
    }
}

fn start(ui: &AppWindow) -> Result<(), String> {
    let dir = with_app(|app| app.store.dir.clone());
    let binary = store::singbox_path(&dir).ok_or("Нет sing-box")?;
    #[cfg(target_os = "linux")]
    if foxray::sys::tun_rights::has(&binary) == Some(false) {
        foxray::sys::tun_rights::grant(&binary, true, false)?;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    let path = dir.join("direct.json");
    std::fs::write(&path, config(port).to_string()).map_err(|e| e.to_string())?;
    let id = with_app(|app| {
        app.run_id += 1;
        app.log.begin_run();
        app.run_id
    });
    let weak = ui.as_weak();
    let runner = Runner::start_confirmed(&binary, &path, port, true, move |ev| {
        on_runner_event(weak.clone(), id, ev)
    })
    .map_err(|e| e.to_string())?;
    with_app(|app| {
        app.direct.runner = Some(runner);
        app.direct.port = port;
    });
    Ok(())
}

pub(super) fn stop(ui: &AppWindow) {
    let Some(runner) = with_app(|app| app.direct.runner.take()) else {
        return;
    };
    with_app(|app| {
        app.run_id += 1;
        app.history.end(app.direct.failed);
        app.direct.port = 0;
    });
    conns::vpn_stopped();
    runner.stop();
    ui.set_direct_active(false);
    reset_speed(ui);
    refresh_routes(ui);
}

pub(super) fn failed(ui: &AppWindow, error: String) {
    with_app(|app| {
        app.direct.failed = true;
        app.log.system(LogKind::Error, "Direct", error);
    });
    stop(ui);
    show_toast(ui, "Direct недоступен · системный сбор");
}

#[test]
fn direct_config() {
    let cfg = config(19091);
    assert_eq!(cfg["route"]["final"], "direct");
    assert_eq!(cfg["outbounds"], json!([{"type":"direct","tag":"direct"}]));
    assert_eq!(cfg["inbounds"][0]["dns_mode"], "disabled");
    assert_eq!(cfg["route"]["rules"], json!([{"action":"sniff"}]));
    assert_eq!(
        cfg["experimental"]["clash_api"]["external_controller"],
        "127.0.0.1:19091"
    );
    if let Some(binary) = std::env::var_os("FOXRAY_TEST_SINGBOX") {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut child = Command::new(binary)
            .args(["check", "-c", "stdin"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(cfg.to_string().as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}
