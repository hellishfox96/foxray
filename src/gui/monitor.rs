//! Пассивный источник живёт только между VPN-сеансами.
use super::*;
use foxray::sysconns::{Monitor, Sample};
use std::sync::mpsc::{self, Receiver, Sender};

pub(super) struct Worker {
    samples: Receiver<Sample>,
    stop: Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Worker {
    fn start(extended: bool) -> Self {
        let (send, samples) = mpsc::sync_channel(1);
        let (stop, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut monitor = Monitor::new(extended);
            loop {
                let start = Instant::now();
                let sample = monitor.sample();
                if let Err(mpsc::TrySendError::Disconnected(_)) = send.try_send(sample) {
                    break;
                }
                if !matches!(
                    rx.recv_timeout(Duration::from_secs(1).saturating_sub(start.elapsed())),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
        });
        Self {
            samples,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
pub(super) fn setup(_ui: &AppWindow) {
    #[cfg(target_os = "linux")]
    {
        let w = _ui.as_weak();
        _ui.on_enable_ebpf(move || {
            let ui = w.unwrap();
            if with_app(|app| app.monitor.is_some()) {
                let enable = !ui.get_ebpf_active();
                stop(&ui);
                start(&ui, enable);
            }
        });
    }
}
fn start(ui: &AppWindow, extended: bool) {
    ui.set_monitor_source("Сбор данных…".into());
    ui.set_offer_ebpf(cfg!(target_os = "linux") && !extended);
    with_app(|app| {
        app.speeds = Default::default();
        app.history.begin_system();
        app.monitor = Some(Worker::start(extended));
    });
}
pub(super) fn stop(ui: &AppWindow) {
    let worker = with_app(|app| app.monitor.take());
    if worker.is_none() {
        return;
    }
    drop(worker);
    with_app(|app| app.history.end(false));
    ui.set_offer_ebpf(false);
    ui.set_ebpf_active(false);
    conns::vpn_stopped();
    reset_speed(ui);
}
pub(super) fn tick(ui: &AppWindow) {
    if !with_app(|app| {
        app.runner.is_none()
            && !app.want_connected
            && app.restart_guard.is_none()
            && app.conn_state != 1
            && app.conn_state != 2
    }) {
        stop(ui);
        return;
    }
    if with_app(|app| app.monitor.is_none()) {
        start(ui, false)
    }
    let Some(s) = with_app(|app| app.monitor.as_ref()?.samples.try_recv().ok()) else {
        return;
    };
    ui.set_offer_ebpf(cfg!(target_os = "linux") && !s.source.starts_with("Запуск"));
    ui.set_ebpf_active(cfg!(target_os = "linux") && s.measured);
    ui.set_monitor_source(if cfg!(windows) && s.measured {
        SharedString::new()
    } else {
        s.source.into()
    });
    ui.set_conns(conns_text(s.list.len() as u32).into());
    traffic::update(ui, s.down, s.up);
    let zap = conns::ZapMatch::current();
    with_app(|app| {
        app.history.peak(s.speed.0, s.speed.1);
        app.speeds.show(ui, s.speed.0, s.speed.1);
        app.history.sample(s.down, s.up, &s.list, &zap);
        app.conns.measured = s.measured;
        app.conns.home = s.list;
    });
    refresh_routes_with(ui, &zap);
    with_app(|app| app.conns.zap = zap);
}
