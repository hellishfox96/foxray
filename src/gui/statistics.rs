use super::{conns, show_toast, stats_db as db, with_app, AppWindow, RowDetail, UsageBar};
use chrono::Local;
use foxray::{
    runner::{human_bytes, human_speed, Conn},
    store::StatisticsSettings as Options,
};
use slint::{ComponentHandle, ModelRc, VecModel, Weak};
use std::{collections::HashMap, path::PathBuf, sync::mpsc, thread, time::Instant};

enum Action {
    Flush,
    Read,
    Apply,
    Clear(i32, i32),
    Export,
    Exit,
}
struct Job {
    action: Action,
    data: db::Batch,
    options: Options,
    period: i32,
    section: i32,
    active: i64,
}
struct Worker {
    tx: mpsc::Sender<Job>,
    join: thread::JoinHandle<()>,
}
pub struct History {
    pub options: Options,
    worker: Option<Worker>,
    data: db::Batch,
    active: i64,
    label: String,
    vpn: bool,
    totals: (u64, u64),
    seen: HashMap<String, (u64, u64)>,
    clock: Instant,
    last: Instant,
    last_ip: String,
}
impl History {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            worker: None,
            data: Default::default(),
            active: 0,
            label: String::new(),
            vpn: false,
            totals: (0, 0),
            seen: HashMap::new(),
            clock: Instant::now(),
            last: Instant::now(),
            last_ip: String::new(),
        }
    }
    fn entry(&mut self, kind: i32, label: String, sid: i64) -> &mut db::Sample {
        let t = Local::now().timestamp() / 60 * 60;
        self.data.entry((t, kind, label, sid)).or_default()
    }
    fn total(&mut self) -> &mut db::Sample {
        self.entry(db::TOTAL, String::new(), 0)
    }
    fn session(&mut self) -> &mut db::Sample {
        self.entry(db::SESSION, self.label.clone(), self.active)
    }
    pub fn begin(&mut self, label: String) {
        self.start(label, true);
    }
    pub fn begin_system(&mut self) {
        self.start("Без VPN".into(), false);
    }
    fn start(&mut self, label: String, vpn: bool) {
        self.vpn = vpn;
        self.active = Local::now().timestamp_millis();
        self.label = label;
        self.clock = Instant::now();
        self.totals = (0, 0);
        self.seen.clear();
        self.last_ip.clear();
        if !self.options.disabled {
            if self.vpn { self.total().count += 1; }
            self.session().count += 1;
        }
    }
    fn elapsed(&mut self) {
        if self.active == 0 {
            return;
        }
        let secs = self.clock.elapsed().as_secs();
        self.clock += std::time::Duration::from_secs(secs);
        if !self.options.disabled && secs > 0 {
            if self.vpn { self.total().seconds += secs; }
            self.session().seconds += secs;
        }
    }
    pub fn end(&mut self, unexpected: bool) {
        if self.active == 0 {
            return;
        }
        self.elapsed();
        if !self.options.disabled {
            self.session().end = if unexpected { 2 } else { 1 };
            if unexpected {
                self.total().failed += 1;
                self.session().failed += 1;
            }
        }
        self.active = 0;
        self.seen.clear();
        self.label.clear();
        self.send(Action::Flush, 0, 0);
    }
    pub fn peak(&mut self, d: u64, u: u64) {
        if self.active != 0 && !self.options.disabled {
            let v = self.total();
            v.peak_down = v.peak_down.max(d);
            v.peak_up = v.peak_up.max(u);
        }
    }
    pub fn ping(&mut self, delay: Option<u32>) {
        if self.active == 0 || self.options.disabled || self.options.no_ping {
            return;
        }
        let v = self.entry(db::PING, self.label.clone(), 0);
        v.count += 1;
        if let Some(ms) = delay {
            v.down += u64::from(ms);
        } else {
            v.failed += 1;
        }
    }
    pub fn ip(&mut self, ip: String) {
        if self.active != 0 && !self.options.disabled && self.options.ip && self.last_ip != ip {
            self.last_ip = ip.clone();
            self.entry(db::IP, ip, 0).count += 1;
        }
    }
    pub fn sample(&mut self, d: u64, u: u64, connections: &[Conn], zap: &conns::ZapMatch) {
        if self.active == 0 {
            return;
        }
        let (down, up) = self.delta(d, u);
        let mut next = HashMap::with_capacity(connections.len());
        let minute = Local::now().timestamp() / 60 * 60;
        for c in connections {
            let route = super::traffic::route_index(zap.classify(c).0);
            if c.id.is_empty() {
                continue;
            }
            next.insert(c.id.clone(), (c.down, c.up));
            let (pd, pu) = self.seen.get(&c.id).copied().unwrap_or_default();
            let delta = (c.down.saturating_sub(pd), c.up.saturating_sub(pu));
            if self.options.disabled || delta == (0, 0) {
                continue;
            }
            let mut add = |k, name: &str| {
                let v = self
                    .data
                    .entry((minute, k, name.to_string(), 0))
                    .or_default();
                v.down += delta.0;
                v.up += delta.1;
            };
            add(db::ROUTE, super::traffic::ROUTES[route]);
            if self.options.apps {
                add(
                    db::APP,
                    if c.process.is_empty() {
                        "Не определено"
                    } else {
                        &c.process
                    },
                );
            }
        }
        self.seen = next;
        if !self.options.disabled {
            self.total().down += down;
            self.total().up += up;
            self.session().down += down;
            self.session().up += up;
        }
    }
    fn delta(&mut self, d: u64, u: u64) -> (u64, u64) {
        let (pd, pu) = self.totals;
        self.totals = (d, u);
        (
            d.checked_sub(pd).unwrap_or(d),
            u.checked_sub(pu).unwrap_or(u),
        )
    }
    fn send(&mut self, action: Action, period: i32, section: i32) {
        self.elapsed();
        self.last = Instant::now();
        if self.data.is_empty() && matches!(action, Action::Flush) {
            return;
        }
        if let Some(w) = &self.worker {
            let _ = w.tx.send(Job {
                action,
                data: std::mem::take(&mut self.data),
                options: self.options,
                period,
                section,
                active: self.active,
            });
        }
    }
    pub fn shutdown(&mut self) {
        self.end(false);
        self.send(Action::Exit, 0, 0);
        if let Some(w) = self.worker.take() {
            drop(w.tx);
            let _ = w.join.join();
        }
    }
}
fn run(dir: PathBuf, weak: Weak<AppWindow>, rx: mpsc::Receiver<Job>) {
    let mut conn = None;
    let mut maintenance = None::<Instant>;
    let mut failed = false;
    for job in rx {
        let exit = matches!(job.action, Action::Exit);
        let result = (|| -> db::Result<_> {
            if exit && conn.is_none() && !dir.join("statistics.db").exists() {
                return Ok((None, None));
            }
            if conn.is_none() {
                conn = Some(db::open(&dir.join("statistics.db"))?);
            }
            let db = conn.as_mut().unwrap();
            let days = [90, 30, 365][job.options.retention.min(2)];
            let limit = [50, 10, 100][job.options.limit.min(2)] * 1024 * 1024;
            if exit && job.options.erase_on_exit {
                db::clear(db, 0, 63)?;
                return Ok((None, None));
            }
            db::save(db, &job.data)?;
            if maintenance.is_none_or(|t| t.elapsed().as_secs() >= 3600)
                || matches!(job.action, Action::Apply)
            {
                db::maintain(db, days, limit, true)?;
                maintenance = Some(Instant::now());
            } else {
                db::trim(db, limit, false)?;
            }
            let message = match job.action {
                Action::Clear(p, mask) => {
                    db::clear(db, db::start(Local::now(), p), mask)?;
                    Some("Статистика очищена".to_owned())
                }
                Action::Export => Some(format!(
                    "Сохранено в папке Foxray · {}",
                    db::export(db, &dir, db::start(Local::now(), job.period))?
                )),
                Action::Flush | Action::Exit => return Ok((None, None)),
                _ => None,
            };
            Ok((
                Some(db::report(db, job.period, job.section, job.active)?),
                message,
            ))
        })();
        if exit {
            break;
        }
        match result {
            Ok((Some(report), msg)) => {
                failed = false;
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    if ui.get_stat_period() == job.period && ui.get_stat_section() == job.section {
                        display(&ui, report);
                    }
                    if let Some(text) = msg {
                        show_toast(&ui, text)
                    }
                });
            }
            Ok(_) => {}
            Err(error) => {
                if !failed || !matches!(job.action, Action::Flush) {
                    let text = format!("Ошибка статистики: {error}");
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_stat_error(text.clone().into());
                        show_toast(&ui, text);
                    });
                }
                failed = true;
            }
        }
    }
}
pub(super) fn display(ui: &AppWindow, r: db::Report) {
    ui.set_stat_error("".into());
    ui.set_stat_down(human_bytes(r.down).into());
    ui.set_stat_up(human_bytes(r.up).into());
    ui.set_stat_total(human_bytes(r.down + r.up).into());
    ui.set_stat_duration(db::duration(r.seconds).into());
    ui.set_stat_sessions(format!("{} / {}", r.count, r.failed).into());
    ui.set_stat_peak(
        format!(
            "↓ {}   ↑ {}",
            human_speed(r.peak_down),
            human_speed(r.peak_up)
        )
        .into(),
    );
    ui.set_stat_size(human_bytes(r.size).into());
    let max = r
        .chart
        .iter()
        .map(|(_, d, u)| d + u)
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    ui.set_stat_bars(ModelRc::new(VecModel::from(
        r.chart
            .into_iter()
            .map(|(label, d, u)| UsageBar {
                label: label.into(),
                down: d as f32 / max,
                up: u as f32 / max,
                caption: format!("↓ {}   ↑ {}", human_bytes(d), human_bytes(u)).into(),
            })
            .collect::<Vec<_>>(),
    )));
    ui.set_stat_rows(ModelRc::new(VecModel::from(
        r.rows
            .into_iter()
            .map(|(value, caption)| RowDetail {
                value: value.into(),
                caption: caption.into(),
            })
            .collect::<Vec<_>>(),
    )));
}
fn show_options(ui: &AppWindow, o: Options) {
    ui.set_stat_enabled(!o.disabled);
    ui.set_stat_apps(o.apps);
    ui.set_stat_ip(o.ip);
    ui.set_stat_ping(!o.no_ping);
    ui.set_stat_exit(o.erase_on_exit);
    ui.set_stat_retention(o.retention.min(2) as i32);
    ui.set_stat_limit(o.limit.min(2) as i32);
}
fn request(ui: &AppWindow, action: Action) {
    with_app(|app| {
        app.history
            .send(action, ui.get_stat_period(), ui.get_stat_section())
    });
}
pub fn tick(ui: &AppWindow) {
    let visible = ui.get_tab() == 0 && ui.get_home_view() == 3 && super::window_visible(ui);
    with_app(|app| {
        if app.history.last.elapsed().as_secs() >= 30 {
            app.history.send(
                if visible { Action::Read } else { Action::Flush },
                ui.get_stat_period(),
                ui.get_stat_section(),
            );
        }
    });
}
pub fn setup(ui: &AppWindow) {
    let (tx, rx) = mpsc::channel();
    let weak = ui.as_weak();
    with_app(|app| {
        let dir = app.store.dir.clone();
        let join = thread::spawn(move || run(dir, weak, rx));
        app.history.worker = Some(Worker { tx, join });
        show_options(ui, app.history.options);
        if app.store.dir.join("statistics.db").exists() {
            app.history.send(Action::Apply, 0, 0);
        }
    });
    let w = ui.as_weak();
    ui.on_stat_read(move || request(&w.unwrap(), Action::Read));
    let w = ui.as_weak();
    ui.on_stat_clear(move |p, m| request(&w.unwrap(), Action::Clear(p, m)));
    let w = ui.as_weak();
    ui.on_stat_export(move || request(&w.unwrap(), Action::Export));
    let w = ui.as_weak();
    ui.on_stat_change(move |key, value| {
        let ui = w.unwrap();
        let result = with_app(|app| {
            let h = &mut app.history;
            let mut o = h.options;
            match key {
                0 => o.disabled = value == 0,
                1 => o.apps = value != 0,
                2 => o.ip = value != 0,
                3 => o.no_ping = value == 0,
                4 => o.erase_on_exit = value != 0,
                5 => o.retention = value as usize,
                6 => o.limit = value as usize,
                _ => return Ok::<_, std::io::Error>(()),
            }
            app.settings.statistics = o;
            if let Err(e) = app.store.save_settings(&app.settings) {
                app.settings.statistics = h.options;
                return Err(e);
            }
            h.elapsed();
            if o.disabled != h.options.disabled && h.active != 0 {
                if o.disabled {
                    h.session().end = 3;
                } else {
                    h.active = Local::now().timestamp_millis();
                    h.session().count += 1;
                }
                h.clock = Instant::now();
            }
            if h.options.disabled != o.disabled || h.options.ip != o.ip {
                h.last_ip.clear();
            }
            h.options = o;
            show_options(&ui, o);
            Ok(())
        });
        if let Err(e) = result {
            show_toast(&ui, format!("Настройки не сохранены: {e}"));
            return;
        }
        request(&ui, Action::Apply);
    });
}
#[test]
fn system_session_keeps_vpn_counters_separate() {
    let mut h = History::new(Options::default());
    h.begin_system();
    h.clock -= std::time::Duration::from_secs(10);
    h.sample(1024, 512, &[], &conns::ZapMatch::default());
    h.elapsed();
    assert_eq!(h.total().down, 1024);
    assert_eq!(h.total().seconds, 0);
    assert_eq!(h.total().count, 0);
    assert!(h.session().seconds >= 10);
}
#[test]
fn counter_baselines_survive_clearing_and_reconnect() {
    let mut h = History::new(Options::default());
    h.begin("test".into());
    assert_eq!(h.delta(80, 10), (80, 10));
    h.data.clear();
    assert_eq!(h.delta(85, 10), (5, 0));
    h.end(false);
    h.begin("test".into());
    assert_eq!(h.delta(90, 20), (90, 20));
    h.ip("192.0.2.1".into());
    assert!(h.data.keys().all(|k| k.1 != db::IP));
    h.end(true);
    assert_eq!(h.total().failed, 1);
}

#[test]
fn active_clear_and_disabled_collection_do_not_restore_old_bytes() -> db::Result<()> {
    let mut h = History::new(Options::default());
    let mut conn = db::open(std::path::Path::new(":memory:"))?;
    let zap = conns::ZapMatch::default();
    let mut c = Conn {
        id: "1".into(),
        process: "fox.exe".into(),
        host: "ignored.example".into(),
        port: 443,
        network: "tcp".into(),
        outbound: "proxy".into(),
        rule: String::new(),
        down: 90,
        up: 10,
        age_secs: None,
    };
    h.begin("A".into());
    h.sample(100, 10, std::slice::from_ref(&c), &zap);
    db::save(&mut conn, &std::mem::take(&mut h.data))?;
    assert!(db::report(&conn, 3, 2, 0)?.rows.is_empty());
    assert_eq!(db::report(&conn, 3, 3, 0)?.rows[0].0, "VPN");
    db::clear(&mut conn, 0, 63)?;
    h.options.disabled = true;
    c.down += 100;
    h.sample(200, 20, std::slice::from_ref(&c), &zap);
    assert!(h.data.is_empty());
    h.options.disabled = false;
    h.options.apps = true;
    c.down += 20;
    h.sample(220, 20, std::slice::from_ref(&c), &zap);
    db::save(&mut conn, &h.data)?;
    let r = db::report(&conn, 3, 2, h.active)?;
    assert_eq!((r.down, r.up), (20, 0));
    assert_eq!(r.rows[0].0, "fox.exe");
    assert_eq!(
        conn.query_row("SELECT sum(d) FROM samples WHERE kind=2", [], |row| row
            .get::<_, u64>(0))?,
        20
    );
    Ok(())
}
