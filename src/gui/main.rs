// Без чёрного окна консоли на Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod edit;
mod diagnostics;
#[cfg(windows)]
mod jumplist;
mod single;
mod conns;
mod monitor;
#[cfg(test)]
mod connection;
mod network_info;
mod stats_db;
mod statistics;
mod traffic;
mod tray;
#[cfg(target_os = "linux")]
mod linux_setup;
mod upd;
mod zap;
#[cfg(windows)]
mod win_frame;

use foxray::link::{Profile, Proto, Security};
use foxray::journal::{self, Journal, Kind as LogKind};
use foxray::restart_guard::RestartGuard;
use foxray::rules::{describe, parse_entry, Action, Entry, RuleList};
use foxray::runner::{human_bytes, Event, Runner};
use foxray::store::{self, AppSettings, Store};
use foxray::subs::{self, Subscription};
use foxray::{build_config, geo, net, parse_many, server_probe, sys, Rules, Settings};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

slint::include_modules!();


#[derive(Clone)]
enum Ping {
    Running,
    Ok(u32),
    Fail,
}

/// Состояние приложения живёт в потоке интерфейса.
struct App {
    history: statistics::History,
    speeds: traffic::SpeedHistory,
    store: Store,
    profiles: Vec<Profile>,
    settings: AppSettings,
    runner: Option<Runner>,
    monitor: Option<monitor::Worker>,
    restart_guard: Option<RestartGuard>,
    network_check: Option<network_info::Check>,
    resolved_server: (String, Vec<std::net::IpAddr>),
    /// Номер текущего запуска — события от старых запусков игнорируем.
    run_id: u64,
    conn_state: i32,
    connected_at: Option<Instant>,
    last_repaint: Option<Instant>,
    log: Journal,
    rules: Rules,
    list_sel: Option<usize>,
    list_draft: Option<RuleList>,
    processes: Vec<String>,
    process_picker_generation: u64,
    process_filter: String,
    pings: HashMap<u64, Ping>,
    pings_running: HashSet<u64>,
    sub_info: HashMap<String, String>,
    search: String,
    collapsed: HashSet<String>,
    autostart: bool,
    tray: Option<tray::Tray>,
    has_tray: bool,
    edit: Option<edit::EditState>,
    /// Пользователь хочет быть подключённым (для автоповтора при обрыве).
    want_connected: bool,
    retry: u32,
    retry_timer: Timer,
    /// Состояние загрузки наборов: тег → «скачивается…» / ошибка.
    set_status: HashMap<String, String>,
    /// Поиск в окне выбора набора.
    set_filter: String,
    last_home_ping: Option<(u64, Instant)>,
    apply_timer: Timer,
    toast_timer: Timer,
    /// Zapret: winws, подбор стратегии, скачивание.
    zap: zap::ZapState,
    /// Страница «Соединения».
    conns: conns::ConnState,
    /// Обновление программы.
    upd: upd::UpdState,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Доступ к состоянию. Внутри нельзя снова вызывать with_app.
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> R {
    APP.with(|a| f(a.borrow_mut().as_mut().expect("App не создан")))
}

fn main() -> Result<(), slint::PlatformError> {
    // Запомнить путь к себе до любых переименований (обновление).
    foxray::update::remember_exe();
    // Linux: помощник zapret с правами root (запускается самим Foxray через pkexec).
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--zapret-helper") {
        std::process::exit(foxray::nfq::helper_main());
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--rule-restart-guard") {
        std::process::exit(foxray::restart_guard::helper_main());
    }
    // Linux: права sing-box на TUN и правило DNS — под pkexec, одним паролем.
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--setup-rights") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(foxray::sys::tun_rights::helper_main(&args));
    }
    // Windows: отрисовка программная — у femtovg/Skia на дробном масштабе экрана (125 %, 150 %)
    // края скруглений (переключатели) получались с «заусенцами». Окно маленькое — CPU хватает.
    // Linux: остаётся обычная (femtovg) — с программной окно в Ubuntu/GNOME не реагировало на нажатия.
    // Свой способ всегда можно задать переменной SLINT_BACKEND (например, winit-skia).
    #[cfg(windows)]
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-software");
    }
    // Linux (X11): масштаб окна. Если рабочий стол не задал Xft.dpi (Xfce, Kali и др.),
    // winit считает масштаб по физическому размеру экрана и на ноутбуках с плотным экраном
    // делает окно в 1.5–2 раза больше, чем всё остальное (оно не влезает по высоте).
    // Тогда берём масштаб рабочего стола (GDK_SCALE) или 1. Свой — через WINIT_X11_SCALE_FACTOR.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WINIT_X11_SCALE_FACTOR").is_none()
        && std::env::var_os("SLINT_SCALE_FACTOR").is_none()
        && std::env::var_os("WAYLAND_DISPLAY").is_none()
    {
        let xft_dpi = std::process::Command::new("xrdb")
            .arg("-query")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Xft.dpi"))
            .unwrap_or(false);
        if !xft_dpi {
            let scale = std::env::var("GDK_SCALE").ok().and_then(|v| v.trim().parse::<f64>().ok()).filter(|f| *f >= 1.0).unwrap_or(1.0);
            std::env::set_var("WINIT_X11_SCALE_FACTOR", scale.to_string());
        }
    }
    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let quit_cmd = std::env::args().any(|a| a == "--quit");
    let toggle_cmd = std::env::args().any(|a| a == "--toggle");

    // Запуск после обновления: ждём, пока старая версия закроется (до 10 с).
    if std::env::args().any(|a| a == "--after-update") {
        for _ in 0..100 {
            if !single::send("ping") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // Уже запущен? Передаём команду ему и выходим.
    // (--minimized — это автозапуск: если копия уже есть, просто ничего не делаем.)
    let cmd = if quit_cmd {
        "quit"
    } else if toggle_cmd {
        "toggle"
    } else if start_minimized {
        "ping"
    } else {
        "show"
    };
    if single::send(cmd) || quit_cmd {
        return Ok(());
    }

    let ui = AppWindow::new()?;
    monitor::setup(&ui);
    ui.on_ring_hit(traffic::ring_hit);
    if !cfg!(windows) {
        ui.set_autostart_title("Запускать при входе в систему".into());
    }
    ui.set_frameless(!cfg!(windows)); // на Windows рамка своя (win_frame), иначе — без рамки

    let store = Store::new(store::app_dir());
    let profiles = store.load_profiles();
    let mut settings = store.load_settings();
    if settings.selected.map_or(true, |s| s >= profiles.len()) {
        settings.selected = if profiles.is_empty() { None } else { Some(0) };
    }
    let mut log = Journal::default();
    let rules_path = store.rules_path();
    let rules = if rules_path.exists() {
        Rules::load(&rules_path.to_string_lossy()).unwrap_or_else(|e| {
            log.system(LogKind::Error, "Правила", format!("Не удалось прочитать rules.json — {e}"));
            Rules::default()
        })
    } else {
        Rules::default()
    };
    let singbox = store::singbox_path(&store.dir);
    // Linux: sing-box, оставшийся от упавшего Foxray, — закрываем (иначе TUN занят).
    #[cfg(unix)]
    if let Some(dir) = store.config_path().parent() {
        foxray::runner::kill_stale(dir);
    }
    let dir_text = store.dir.display().to_string();

    APP.with(|a| {
        *a.borrow_mut() = Some(App {
            history: statistics::History::new(settings.statistics),
            speeds: Default::default(),
            store,
            profiles,
            settings,
            runner: None,
            monitor: None,
            restart_guard: None,
            network_check: None,
            resolved_server: Default::default(),
            run_id: 0,
            conn_state: 0,
            connected_at: None,
            last_repaint: None,
            log,
            rules,
            list_sel: None,
            list_draft: None,
            processes: Vec::new(),
            process_picker_generation: 0,
            process_filter: String::new(),
            pings: HashMap::new(),
            pings_running: HashSet::new(),
            sub_info: HashMap::new(),
            search: String::new(),
            collapsed: HashSet::new(),
            autostart: sys::autostart::is_enabled(),
            tray: None,
            has_tray: false,
            edit: None,
            want_connected: false,
            retry: 0,
            retry_timer: Timer::default(),
            set_status: HashMap::new(),
            set_filter: String::new(),
            last_home_ping: None,
            apply_timer: Timer::default(),
            toast_timer: Timer::default(),
            zap: Default::default(),
            conns: Default::default(),
            upd: Default::default(),
        })
    });

    ui.set_version(format!("Foxray {}", foxray::BUILD_VERSION).into());
    refresh_settings(&ui);
    refresh_servers(&ui);
    refresh_rules(&ui);
    refresh_subs(&ui);
    refresh_log(&ui);
    refresh_home(&ui);
    reset_speed(&ui);
    set_conn(&ui, 0, None);
    if singbox.is_none() {
        set_conn(&ui, 3, Some(format!("Не найден {} — положи его в папку {dir_text}", store::SINGBOX_EXE)));
    }

    // Версия sing-box — в фоне, чтобы не тормозить запуск.
    if let Some(sb) = singbox.clone() {
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let mut cmd = std::process::Command::new(sb);
            cmd.arg("version");
            sys::hide_window(&mut cmd);
            let v = cmd
                .output()
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(|l| l.replace("sing-box version ", "")))
                .unwrap_or_default();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_version(format!("Foxray {} · sing-box {v}", foxray::BUILD_VERSION).into());
                }
            });
        });
    }

    // ---- Трей (Windows и Linux, только в режиме «Закрыть → в трей») ----
    ensure_tray();
    let has_tray = with_app(|app| app.has_tray);

    // Команды от второй копии (повторный запуск, «Выйти»).
    {
        let weak = ui.as_weak();
        let res = single::listen(move |cmd| {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else { return };
                match cmd.as_str() {
                    "show" => show_window(&ui),
                    "toggle" => toggle(&ui),
                    "quit" => {
                        let _ = slint::quit_event_loop();
                    }
                    _ => {}
                }
            });
        });
        if let Err(e) = res {
            with_app(|app| push_log(app, format!("foxray: защита от второй копии не работает — {e}")));
        }
    }

    setup_window(&ui);
    setup_home(&ui);
    statistics::setup(&ui);
    setup_servers(&ui);
    diagnostics::setup(&ui);
    setup_editor(&ui);
    setup_rules(&ui);
    #[cfg(windows)]
    if let Err(error) = foxray::app_firewall::remove_legacy_filters() {
        let message = format!("Не удалось снять старые фильтры Foxray: {error}");
        ui.set_settings_message(message.clone().into());
        show_toast(&ui, message.clone());
        with_app(|app| app.log.system(LogKind::Error, "Фильтры Windows", message));
    }
    setup_settings(&ui);
    zap::setup(&ui);
    conns::setup(&ui);
    #[cfg(target_os = "linux")]
    linux_setup::setup(&ui);
    upd::setup(&ui);

    // Закрытие окна (Alt+F4) — так же, как наша кнопка «Закрыть».
    {
        let w = ui.as_weak();
        ui.window().on_close_requested(move || {
            if let Some(ui) = w.upgrade() {
                close_window(&ui);
            }
            CloseRequestResponse::KeepWindowShown
        });
    }

    // События трея опрашиваем таймером в потоке интерфейса.
    let tray_poll = Timer::default();
    if HAS_TRAY {
        let w = ui.as_weak();
        tray_poll.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            if let Some(ui) = w.upgrade() {
                poll_tray(&ui);
            }
        });
    }

    // Время подключения — раз в секунду.
    let clock = Timer::default();
    {
        let w = ui.as_weak();
        clock.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(ui) = w.upgrade() else { return };
            if ui.get_tab() == 0 && window_visible(&ui) && refresh_uptime(&ui) {
                if with_app(|app| app.last_repaint.is_none_or(|t| t.elapsed() >= Duration::from_secs(60))) {
                    repaint_window(&ui);
                } else {
                    ui.window().request_redraw();
                }
            }
            auto_ping_home(&ui);
            statistics::tick(&ui);
            zap::tick(&ui);
            monitor::tick(&ui);
            if ui.get_tab() == 3 && ui.get_settings_view() == 1 && with_app(|app| app.log.dirty) {
                refresh_log(&ui);
            }
        });
    }

    if !(start_minimized && has_tray) {
        ui.show()?;
        if start_minimized {
            use slint::winit_030::WinitWindowAccessor;
            let weak = ui.as_weak();
            slint::spawn_local(async move {
                let Some(ui) = weak.upgrade() else { return };
                if ui.window().winit_window().await.is_ok() {
                    let _ = style_window(&ui);
                    minimize_window(&ui);
                }
            }).map_err(|error| error.to_string())?;
        }
    }
    // Меню на кнопке в панели задач (правый клик).
    update_jumplist(false);

    // Zapret (если включён) — сразу, ещё до подключения VPN.
    zap::apply(&ui);

    // Готовые наборы: скачать недостающие / обновить старше недели.
    update_sets(&ui, false);
    // Если Foxray не закрывают неделями — проверяем свежесть наборов раз в 6 часов.
    let sets_timer = Timer::default();
    {
        let w = ui.as_weak();
        sets_timer.start(TimerMode::Repeated, Duration::from_secs(6 * 3600), move || {
            if let Some(ui) = w.upgrade() {
                update_sets(&ui, false);
            }
        });
    }

    // Рамка: ждём, пока появится настоящее окно, и ставим её (каждые 20 мс, до 5 с).
    let frame_timer = Timer::default();
    {
        let w = ui.as_weak();
        let tries = std::cell::Cell::new(0u32);
        frame_timer.start(TimerMode::Repeated, Duration::from_millis(20), move || {
            let n = tries.get();
            if n == u32::MAX {
                return; // уже готово
            }
            let Some(ui) = w.upgrade() else { return };
            if !ui.window().is_visible() {
                return; // окно спрятано (старт в трей) — поставим при показе
            }
            if style_window(&ui) {
                tries.set(u32::MAX);
                if cfg!(windows) {
                    with_app(|app| push_log(app, "foxray: рамка окна подключена".into()));
                }
            } else if n == 250 {
                with_app(|app| push_log(app, "foxray: не удалось получить окно для рамки".into()));
                tries.set(n + 1);
            } else {
                tries.set(n + 1);
            }
        });
    }

    if with_app(|app| app.settings.connect_on_start && app.settings.selected.and_then(|i| app.profiles.get(i)).is_some()) && singbox.is_some() {
        if start_minimized {
            // Автозапуск с Windows: сеть может быть ещё не готова — ждём до минуты.
            wait_network_then_connect(&ui);
        } else {
            connect(&ui);
        }
    } else {
        network_info::start(&ui);
    }
    if with_app(|app| !app.settings.subscriptions.is_empty()) {
        update_subs(&ui, None);
    }

    let result = slint::run_event_loop_until_quit();

    // Выход — гасим sing-box и убираем иконку.
    network_info::cancel();
    monitor::stop(&ui);
    with_app(|app| app.history.shutdown());
    zap::stop_all();
    let runner = with_app(|app| {
        app.tray = None;
        app.runner.take()
    });
    if let Some(r) = runner {
        r.stop();
    }
    drop(with_app(|app| app.restart_guard.take()));
    result
}

fn show_toast(ui: &AppWindow, text: impl Into<SharedString>) {
    ui.set_toast(text.into());
    let w = ui.as_weak();
    with_app(|app| {
        app.toast_timer.start(TimerMode::SingleShot, Duration::from_millis(1800), move || {
            if let Some(ui) = w.upgrade() {
                ui.set_toast("".into());
            }
        })
    });
}

// =====================================================================
// Окно без системной рамки
// =====================================================================

fn setup_window(ui: &AppWindow) {
    use slint::winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor};

    let w = ui.as_weak();
    ui.window().on_winit_window_event(move |_, event| {
        if matches!(event, WindowEvent::Focused(true) | WindowEvent::Occluded(false))
            || matches!(event, WindowEvent::Resized(size) if size.width > 0 && size.height > 0)
        {
            let _ = w.upgrade_in_event_loop(|ui| repaint_window(&ui));
        }
        EventResult::Propagate
    });

    let w = ui.as_weak();
    ui.on_start_drag(move || {
        let ui = w.unwrap();
        ui.window().with_winit_window(|win| {
            let _ = win.drag_window();
        });
        // Перетаскивание окна забирает себе отпускание кнопки мыши (его получает оконный
        // менеджер, а не Foxray). Slint тогда считает кнопку всё ещё зажатой на полосе
        // заголовка и отдаёт ей все следующие нажатия — окно «перестаёт откликаться».
        // Сообщаем об отпускании сами (отложенно — после начала перетаскивания).
        let w2 = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(50), move || {
            if let Some(ui) = w2.upgrade() {
                use slint::platform::{PointerEventButton, WindowEvent};
                let pos = slint::LogicalPosition::new(0.0, 0.0);
                ui.window().dispatch_event(WindowEvent::PointerReleased { position: pos, button: PointerEventButton::Left });
                ui.window().dispatch_event(WindowEvent::PointerExited);
            }
        });
    });

    let w = ui.as_weak();
    ui.on_minimize(move || {
        let _ = w.upgrade_in_event_loop(|ui| minimize_window(&ui));
    });

    let w = ui.as_weak();
    ui.on_close_window(move || close_window(&w.unwrap()));

    ui.on_quit_app(|| {
        let _ = slint::quit_event_loop();
    });

    let w = ui.as_weak();
    ui.on_set_close_action(move |a| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.close_action = a;
            let _ = app.store.save_settings(&app.settings);
        });
        ui.set_close_action(a);
        ensure_tray();
    });
}

/// Кнопка «Закрыть» / Alt+F4 — по настройке.
fn close_window(ui: &AppWindow) {
    let (action, has_tray) = with_app(|app| (app.settings.close_action, app.has_tray));
    match action {
        0 if has_tray => {
            let _ = ui.hide();
        }
        2 => {
            let _ = slint::quit_event_loop();
        }
        // В панель задач (или трея нет — например, его не поддерживает рабочий стол).
        _ => minimize_window(ui),
    }
}

fn minimize_window(ui: &AppWindow) {
    if is_wayland(ui) {
        // Композитор вправе проигнорировать запрос xdg_toplevel.set_minimized.
        if with_app(|app| app.has_tray) && ui.hide().is_ok() {
            return;
        }
        use slint::winit_030::WinitWindowAccessor;
        ui.window().with_winit_window(|window| window.set_minimized(true));
        return;
    }
    ui.window().set_minimized(true);
}

fn is_wayland(ui: &AppWindow) -> bool {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use slint::winit_030::WinitWindowAccessor;
    ui.window()
        .with_winit_window(|window| {
            window.window_handle().is_ok_and(|handle| matches!(handle.as_raw(), RawWindowHandle::Wayland(_)))
        })
        .unwrap_or(false)
}

fn window_visible(ui: &AppWindow) -> bool {
    ui.window().is_visible() && !ui.window().is_minimized()
}

fn refresh_uptime(ui: &AppWindow) -> bool {
    let Some(connected_at) = with_app(|app| app.connected_at) else { return false };
    let s = connected_at.elapsed().as_secs();
    let uptime = format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
    if uptime == ui.get_uptime().as_str() {
        return false;
    }
    ui.set_uptime(uptime.into());
    true
}

fn repaint_window(ui: &AppWindow) {
    if !window_visible(ui) {
        return;
    }
    refresh_uptime(ui);
    let repaint = with_app(|app| {
        if app.last_repaint.is_some_and(|t| t.elapsed() < Duration::from_millis(100)) {
            return false;
        }
        app.last_repaint = Some(Instant::now());
        true
    });
    // Запрос кадра сам по себе оставляет неизменившиеся области в кэше рендерера.
    if repaint {
        ui.set_repaint_background(!ui.get_repaint_background());
    }
    ui.window().request_redraw();
}

/// Трей поддерживается в Windows и Linux.
const HAS_TRAY: bool = cfg!(any(windows, target_os = "linux"));

/// Трей есть только в режиме «Закрыть → в трей».
fn ensure_tray() {
    let want = HAS_TRAY && with_app(|app| app.settings.close_action == 0);
    let have = with_app(|app| app.tray.is_some());
    if want && !have {
        let st = tray_state();
        match tray::Tray::new(&st) {
            Ok(t) => with_app(|app| app.tray = Some(t)),
            Err(e) => with_app(|app| push_log(app, format!("foxray: трей недоступен — {e}"))),
        }
    } else if !want && have {
        with_app(|app| app.tray = None);
    }
    with_app(|app| app.has_tray = app.tray.is_some());
}

/// HWND окна (на других системах — None).
#[cfg_attr(not(windows), allow(dead_code))]
fn native_hwnd(ui: &AppWindow) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use slint::winit_030::WinitWindowAccessor;
    ui.window()
        .with_winit_window(|win| match win.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        })
        .flatten()
}

/// Рамка как в Telegram: окно Windows с тенью и скруглением, но без стандартного заголовка.
/// Возвращает true, если окно уже существует и рамка поставлена.
/// Важно: настоящее окно Windows Slint создаёт только после старта цикла событий,
/// поэтому сразу после show() его ещё нет — main повторяет попытки таймером.
fn style_window(ui: &AppWindow) -> bool {
    #[cfg(windows)]
    {
        use slint::winit_030::winit::platform::windows::{CornerPreference, WindowExtWindows};
        use slint::winit_030::WinitWindowAccessor;
        let Some(hwnd) = native_hwnd(ui) else { return false };
        // 26 — высота полосы, 48 — две кнопки по 22 + отступ 4 справа (app.slint).
        unsafe { win_frame::install(hwnd as _, ui.get_frame_width(), ui.get_frame_height(), 26, 48) };
        ui.window().with_winit_window(|win| win.set_corner_preference(CornerPreference::Round));
        true
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        true
    }
}

// =====================================================================
// Главная
// =====================================================================

fn setup_home(ui: &AppWindow) {
    ui.on_check_network({
        let w = ui.as_weak();
        move || network_info::start(&w.unwrap())
    });
    let w = ui.as_weak();
    ui.on_toggle_connection(move || toggle(&w.unwrap()));

    let w = ui.as_weak();
    ui.on_set_mode(move |i| {
        let ui = w.unwrap();
        let action = if i == 1 { Action::Direct } else { Action::Proxy };
        let changed = with_app(|app| {
            if app.rules.final_action == action {
                return false;
            }
            app.rules.final_action = action;
            true
        });
        if !changed {
            return;
        }
        ui.set_final_action(i);
        rules_changed(&ui, true);
    });

    let w = ui.as_weak();
    let w2 = ui.as_weak();
    ui.on_open_zapret_list(move || {
        // Со страницы zapret: «Свои сайты» → список «Через zapret» («назад» — в «Правила»).
        let ui = w2.unwrap();
        let i = with_app(|app| {
            let i = app.rules.lists.iter().position(|l| l.action == Action::Zapret);
            app.list_sel = i;
            app.list_draft = None;
            i
        });
        if i.is_some() {
            ui.set_list_name("".into());
            refresh_rules(&ui);
            ui.set_list_from_home(false);
            ui.set_rules_view(1);
            ui.set_tab(2);
        }
    });
    ui.on_route_clicked(move |target| {
        let ui = w.unwrap();
        match target {
            0 => (), // На главной маршрут по умолчанию только отображается.
            // Строка zapret — сразу список «Через zapret» в правилах («назад» вернёт на главную).
            1 => {
                let i = with_app(|app| {
                    let i = app.rules.lists.iter().position(|l| l.action == Action::Zapret);
                    app.list_sel = i;
                    app.list_draft = None;
                    i
                });
                if i.is_some() {
                    ui.set_list_name("".into());
                    refresh_rules(&ui);
                    ui.set_list_from_home(true);
                    ui.set_rules_view(1);
                    ui.set_tab(2);
                }
            }
            _ => {
                ui.invoke_close_rule_editor();
                ui.set_rules_view(0);
                ui.set_tab(2);
            }
        }
    });
}

/// Короткая метка сервера для квадратика: «Lucario-volcano-MSK» → «MSK».
/// «🇳🇱 Amsterdam» → «NL», «DE-Frankfurt-2» → «DE2», «Germany 1» → «GE1».
///   1. флаг страны в имени → код страны;
///   2. иначе слово из 2–4 букв (сначала ЗАГЛАВНЫЕ, ближе к концу — важнее);
///   3. иначе первые две буквы имени.
/// Номер сервера (последнее слово из 1–2 цифр) дописывается: два сервера одной страны различимы.
fn tag_for(name: &str) -> String {
    // Флаг — пара «региональных» символов: 🇳 🇱 → N L.
    let regional: Vec<char> = name
        .chars()
        .filter_map(|c| {
            let u = c as u32;
            (0x1F1E6..=0x1F1FF).contains(&u).then(|| char::from_u32('A' as u32 + (u - 0x1F1E6)).unwrap())
        })
        .collect();
    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let number = words
        .last()
        .filter(|w| w.len() <= 2 && w.chars().all(|c| c.is_ascii_digit()))
        .map(|w| w.to_string())
        .unwrap_or_default();
    let short = |w: &&str| (2..=4).contains(&w.chars().count()) && w.chars().all(|c| c.is_alphabetic());
    let code = if regional.len() >= 2 {
        regional[..2].iter().collect::<String>()
    } else if let Some(w) = words.iter().rev().find(|w| short(w) && w.chars().all(|c| c.is_uppercase())) {
        w.to_string()
    } else if let Some(w) = words.iter().rev().find(|w| short(w)) {
        w.to_uppercase()
    } else {
        name.chars().filter(|c| c.is_alphabetic()).take(2).collect::<String>().to_uppercase()
    };
    let code = if code.is_empty() { "?".to_string() } else { code };
    // Не длиннее 5 символов — иначе не влезет в квадратик в списке серверов.
    if !number.is_empty() && code.chars().count() + number.len() <= 5 {
        format!("{code}{number}")
    } else {
        code
    }
}

#[cfg(test)]
mod tag_tests {
    use super::tag_for;

    #[test]
    fn tags() {
        assert_eq!(tag_for("Lucario-volcano-toxashhh-MSK"), "MSK");
        assert_eq!(tag_for("🇳🇱 Amsterdam"), "NL");
        assert_eq!(tag_for("🇩🇪 Germany #2"), "DE2");
        assert_eq!(tag_for("DE-Frankfurt-2"), "DE2");
        assert_eq!(tag_for("Germany 1"), "GE1");
        assert_eq!(tag_for("Germany 2"), "GE2");
        assert_eq!(tag_for("Server de"), "DE");
        assert_eq!(tag_for("Финляндия FI"), "FI");
        assert_eq!(tag_for("Москва"), "МО");
        assert_eq!(tag_for("hy2-fast-NL-12"), "NL12");
        assert_eq!(tag_for("12345"), "?");
    }
}

fn refresh_home(ui: &AppWindow) {
    with_app(|app| {
        ui.set_final_action(if app.rules.final_action == Action::Direct { 1 } else { 0 });
        let selected = app.settings.selected.and_then(|i| app.profiles.get(i));
        match selected {
            Some(p) => {
                ui.set_has_server(true);
                ui.set_cur_tag(tag_for(&p.name).into());
                let key = ping_key(p);
                let ping = match app.pings.get(&key) {
                    Some(Ping::Ok(ms)) => format!("{ms} мс"),
                    Some(Ping::Fail) => "нет ответа".into(),
                    _ => String::new(),
                };
                ui.set_cur_ping(ping.into());
            }
            None => {
                ui.set_has_server(false);
                ui.set_cur_ping("".into());
            }
        }
    });
    refresh_routes(ui);
}

/// «1 соединение», «3 соединения», «25 соединений».
fn conns_text(n: u32) -> String {
    let word = match (n % 10, n % 100) {
        (1, r) if r != 11 => "соединение",
        (2..=4, r) if !(12..=14).contains(&r) => "соединения",
        _ => "соединений",
    };
    format!("{n} {word}")
}

/// Коротко о содержимом списков: «Российские сайты, qbittorrent и ещё 2».
fn summarize(lists: &[&RuleList]) -> String {
    // Сначала понятные названия наборов («Российские сайты»), потом программы и домены.
    let mut names: Vec<String> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    for l in lists {
        for e in &l.entries {
            if let Some(svc) = geo::service_of(e) {
                if !names.iter().any(|n| n == svc.name) {
                    names.push(svc.name.to_string());
                }
                continue;
            }
            let name = {
                let e = e.trim();
                let e = e.split_once(':').filter(|(k, _)| matches!(*k, "process" | "domain" | "full" | "keyword" | "geosite" | "geoip" | "port")).map(|(_, v)| v).unwrap_or(e);
                let base = e.rsplit(['\\', '/']).next().unwrap_or(e);
                base.strip_suffix(".exe").or_else(|| base.strip_suffix(".EXE")).unwrap_or(base).to_string()
            };
            if !name.is_empty() && !other.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                other.push(name);
            }
        }
    }
    names.extend(other);
    // Строка узкая: влезает ~26 символов, дальше — «и ещё N».
    let mut shown = 0;
    let mut len = 0;
    for n in &names {
        let add = n.chars().count() + if shown > 0 { 2 } else { 0 };
        if shown > 0 && len + add > 26 {
            break;
        }
        len += add;
        shown += 1;
    }
    if shown < names.len() {
        format!("{} и ещё {}", names[..shown].join(", "), names.len() - shown)
    } else {
        names.join(", ")
    }
}

/// «Куда идёт трафик» на главной.
fn refresh_routes(ui: &AppWindow) {
    refresh_routes_with(ui, &conns::ZapMatch::current());
}
fn refresh_routes_with(ui: &AppWindow, zm: &conns::ZapMatch) {
    let zap = zap::home_route();
    let rows = with_app(|app| {
        // Число и объём открытых соединений у каждого маршрута.
        // Группа: 0 — «всё остальное», 1 — zapret, 2 — списки «напрямую», 3 — списки «через VPN».
        let mut routes = [(0u32, 0u64); 4];
        let monitoring = app.monitor.is_some();
        let direct_mode = monitoring || app.rules.final_action == Action::Direct;
        for c in &app.conns.home {
            let (kind, _) = zm.classify(c);
            let g = if kind == 1 {
                1
            } else if monitoring || c.rule == "final" || c.rule.is_empty() && ((kind == 0) != direct_mode) {
                0
            } else if kind == 2 {
                2
            } else if kind == 0 {
                3
            } else {
                continue;
            };
            routes[g].0 += 1;
            routes[g].1 += c.down + c.up;
        }
        let have_stats = !app.conns.home.is_empty();
        let info = |g: usize| -> String {
            if !have_stats {
                return String::new();
            }
            let (n, bytes) = routes[g];
            if n == 0 {
                return "нет соединений".into();
            }
            if monitoring && !app.conns.measured { return conns_text(n); }
            format!("{} · {}", conns_text(n), human_bytes(bytes).replace('.', ","))
        };
        let on = app.conn_state == 1 || app.conn_state == 2;
        let all_vpn = app.rules.final_action != Action::Direct;
        let active = |a: Action| -> Vec<&RuleList> {
            app.rules
                .lists
                .iter()
                .filter(|l| l.enabled && l.action == a && !l.entries.is_empty())
                .collect()
        };
        let row = |title: String, sub: &str, chip: &str, kind: i32, target: i32| RouteRow {
            title: title.into(),
            sub: sub.into(),
            chip: chip.into(),
            kind,
            target,
        };
        let mut rows = Vec::new();
        // Изменение режима доступно на вкладке «Правила».
        rows.push(match (on, all_vpn) {
            (true, true) => row("Маршрут по умолчанию".into(), &info(0), "VPN", 0, 0),
            (true, false) => row("Маршрут по умолчанию".into(), &info(0), "напрямую", 2, 0),
            (false, _) if monitoring => row("Маршрут по умолчанию".into(), &info(0), "напрямую", 2, 0),
            (false, true) => row("Маршрут по умолчанию".into(), "", "напрямую", 4, 0),
            (false, false) => row("Маршрут по умолчанию".into(), "", "напрямую", 2, 0),
        });
        if let Some((title, sub, running)) = zap {
            let sub = if sub.is_empty() && (on || monitoring) { info(1) } else { sub };
            rows.push(row(title, &sub, "zapret", if running { 1 } else { 4 }, 1));
        }
        let direct = active(Action::Direct);
        if !monitoring && !direct.is_empty() {
            rows.push(row(summarize(&direct), &if on { info(2) } else { String::new() }, "напрямую", 2, 2));
        }
        if !all_vpn {
            let proxy = active(Action::Proxy);
            if !proxy.is_empty() {
                rows.push(row(summarize(&proxy), &if on { info(3) } else { "с VPN".into() }, "VPN", if on { 0 } else { 4 }, 2));
            }
        }
        let block = active(Action::Block);
        if !block.is_empty() {
            rows.push(row(summarize(&block), if on { "" } else { "с VPN" }, "блок", if on { 3 } else { 4 }, 2));
        }
        rows
    });
    ui.set_routes(ModelRc::new(VecModel::from(rows)));
}

fn reset_speed(ui: &AppWindow) {
    ui.set_traffic_selection(-1);
    traffic::SpeedHistory::default().show(ui, 0, 0);
    traffic::update(ui, 0, 0);
    ui.set_conns("—".into());
}
// =====================================================================
// Серверы
// =====================================================================

fn setup_servers(ui: &AppWindow) {
    let w = ui.as_weak();
    ui.on_select_server(move |i| select_server(&w.unwrap(), i as usize));

    let w = ui.as_weak();
    ui.on_remove_server(move |i| {
        let ui = w.unwrap();
        let i = i as usize;
        let was_active = with_app(|app| app.runner.is_some() && app.settings.selected == Some(i));
        if was_active {
            disconnect(&ui);
        }
        let name = with_app(|app| {
            if i >= app.profiles.len() {
                return None;
            }
            let key = selected_key(app).filter(|_| app.settings.selected != Some(i));
            let p = app.profiles.remove(i);
            // Удалённый сервер — и из избранного.
            app.settings.favorites.retain(|f| !f.matches(&p));
            reselect(app, key);
            save_all(app);
            Some(p.name)
        });
        refresh_servers(&ui);
        refresh_home(&ui);
        refresh_subs(&ui);
        refresh_tray();
        if let Some(n) = name {
            show_toast(&ui, format!("Удалён «{n}»"));
        }
    });

    let w = ui.as_weak();
    ui.on_rename_server(move |i, name| {
        let name = name.trim().to_string();
        if name.is_empty() {
            return;
        }
        with_app(|app| {
            if let Some(p) = app.profiles.get_mut(i as usize) {
                p.name = name;
                let _ = app.store.save_profiles(&app.profiles);
            }
        });
        let ui = w.unwrap();
        refresh_servers(&ui);
        refresh_home(&ui);
        refresh_tray();
    });

    let w = ui.as_weak();
    ui.on_copy_link(move |i| {
        let ui = w.unwrap();
        let link = with_app(|app| app.profiles.get(i as usize).map(|p| {
            if let Some(raw)= &p.xray_outbound { serde_json::to_string_pretty(&serde_json::json!({"outbounds":[raw]})).unwrap_or_default() } else {p.to_link()}
        }));
        if let Some(link) = link {
            match arboard::Clipboard::new().and_then(|mut c| c.set_text(link)) {
                Ok(()) => show_toast(&ui, "Скопировано"),
                Err(e) => show_toast(&ui, format!("Буфер обмена недоступен: {e}")),
            }
        }
    });

    let w = ui.as_weak();
    ui.on_toggle_xray(move |i| {
        let ui=w.unwrap();
        let result=with_app(|app| -> Result<(),String> {
            if app.runner.is_some() || app.want_connected || app.restart_guard.is_some() {return Err("Сначала отключите VPN".into());}
            let p=app.profiles.get(i as usize).ok_or("Сервер не найден")?;
            if p.xray_outbound.is_some() {return Err("Нативный профиль требует Xray".into());}
            let mut list=app.profiles.clone();
            list[i as usize].prefer_xray=!p.prefer_xray;
            if list[i as usize].prefer_xray {foxray::xray::outbound(&list[i as usize])?;}
            app.store.save_profiles(&list).map_err(|_|"Не удалось сохранить ядро".to_string())?;
            app.profiles=list; Ok(())
        });
        match result {Ok(())=>{refresh_servers(&ui);refresh_home(&ui);show_toast(&ui,"Ядро профиля изменено");}, Err(e)=>show_toast(&ui,e)}
    });

    let w = ui.as_weak();
    ui.on_search(move |t| {
        with_app(|app| app.search = t.trim().to_lowercase());
        refresh_servers(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_toggle_group(move |key| {
        with_app(|app| {
            let k = key.to_string();
            if !app.collapsed.remove(&k) {
                app.collapsed.insert(k);
            }
        });
        refresh_servers(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_refresh_group(move |key| update_subs(&w.unwrap(), Some(key.to_string())));

    let w = ui.as_weak();
    ui.on_toggle_fav(move |i| {
        let ui = w.unwrap();
        let added = with_app(|app| {
            let p = app.profiles.get(i as usize)?.clone();
            let added = if is_favorite(app, &p) {
                app.settings.favorites.retain(|f| !f.matches(&p));
                false
            } else {
                app.settings.favorites.push(store::Favorite::of(&p));
                true
            };
            let _ = app.store.save_settings(&app.settings);
            Some(added)
        });
        refresh_servers(&ui);
        if let Some(a) = added {
            show_toast(&ui, if a { "Добавлено в избранное" } else { "Убрано из избранного" });
        }
    });

    let w = ui.as_weak();
    ui.on_copy_sub_link(move |key| {
        let ui = w.unwrap();
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(key.to_string())) {
            Ok(()) => show_toast(&ui, "Ссылка на подписку скопирована"),
            Err(e) => show_toast(&ui, format!("Буфер обмена недоступен: {e}")),
        }
    });

    let w = ui.as_weak();
    ui.on_remove_sub_key(move |key| remove_subscription(&w.unwrap(), &key));

    let w = ui.as_weak();
    ui.on_rename_group(move |key, name| {
        let ui = w.unwrap();
        let name = name.trim().to_string();
        with_app(|app| {
            if let Some(s) = app.settings.subscriptions.iter_mut().find(|s| s.url == key.as_str()) {
                // Пусто — вернуть имя по адресу.
                s.name = if name.is_empty() { Subscription::from_url(&s.url).name } else { name };
                let _ = app.store.save_settings(&app.settings);
            }
        });
        refresh_servers(&ui);
        refresh_subs(&ui);
        refresh_tray();
    });

    let w = ui.as_weak();
    ui.on_ping_all(move || ping_all(&w.unwrap()));

    ui.on_read_clipboard(|| read_clipboard().into());

    let w = ui.as_weak();
    ui.on_open_add(move || {
        let ui = w.unwrap();
        ui.set_add_error("".into());
        if ui.get_add_text().trim().is_empty() {
            let clip = read_clipboard();
            if clip.contains("://") {
                ui.set_add_text(clip.trim().into());
            }
        }
        ui.set_adding(true);
    });

    let w = ui.as_weak();
    ui.on_add_links(move |text| add_links(&w.unwrap(), &text));
}

fn read_clipboard() -> String {
    arboard::Clipboard::new().and_then(|mut c| c.get_text()).unwrap_or_default()
}

fn toggle(ui: &AppWindow) {
    // Идёт ожидание повтора — нажатие означает «хватит».
    if with_app(|app| app.runner.is_some() || app.want_connected || app.restart_guard.is_some()) {
        disconnect(ui);
    } else {
        with_app(|app| app.retry = 0); // ручное включение — попытки заново
        connect(ui);
    }
}

fn select_server(ui: &AppWindow, i: usize) {
    let changed = with_app(|app| {
        if i >= app.profiles.len() {
            return false;
        }
        let changed = app.settings.selected != Some(i);
        app.settings.selected = Some(i);
        let _ = app.store.save_settings(&app.settings);
        changed
    });
    refresh_servers(ui);
    refresh_home(ui);
    refresh_tray();
    if changed && with_app(|app| app.runner.is_some()) {
        reconnect(ui);
    }
}

fn add_links(ui: &AppWindow, text: &str) {
    let mut sub_urls = Vec::new();
    let mut plain = String::new();
    for line in text.split_whitespace() {
        if subs::is_subscription_url(line) {
            sub_urls.push(line.to_string());
        } else {
            plain.push_str(line);
            plain.push('\n');
        }
    }
    let (new, errors) = parse_many(&plain);
    let n_new = new.len();

    let n_subs = with_app(|app| {
        let first_new = app.profiles.len();
        app.profiles.extend(new);
        if app.settings.selected.is_none() && n_new > 0 {
            app.settings.selected = Some(first_new);
        }
        let mut added = 0;
        for url in sub_urls {
            if !app.settings.subscriptions.iter().any(|s| s.url == url) {
                app.settings.subscriptions.push(Subscription::from_url(&url));
                added += 1;
            }
        }
        save_all(app);
        added
    });

    let err_text = errors.iter().map(|(_, e)| e.to_string()).collect::<Vec<_>>().join("\n");
    if n_new == 0 && n_subs == 0 {
        ui.set_add_error(if err_text.is_empty() { "Вставь ссылку".into() } else { err_text.into() });
        return;
    }
    ui.set_add_error("".into());
    ui.set_add_text("".into());
    ui.set_adding(false);
    refresh_servers(ui);
    refresh_home(ui);
    refresh_subs(ui);
    refresh_tray();
    let mut msg = Vec::new();
    if n_new > 0 {
        msg.push(format!("Добавлено: {n_new}"));
    }
    if n_subs > 0 {
        msg.push("подписка загружается…".to_string());
    }
    if !errors.is_empty() {
        msg.push(format!("пропущено {}", errors.len()));
    }
    show_toast(ui, msg.join(", "));
    if n_subs > 0 {
        update_subs(ui, None);
    }
}

/// На «Главной» обновляем результат текущего сервера, когда замеру уже минута.
fn auto_ping_home(ui: &AppWindow) {
    if ui.get_tab() != 0 || !window_visible(ui) || ui.get_state() != 2 {
        return;
    }
    let target = with_app(|app| {
        let profile = app.settings.selected.and_then(|i| app.profiles.get(i))?;
        let key = ping_key(profile);
        let fresh = app.last_home_ping.is_some_and(|(saved, at)| {
            saved == key && at.elapsed() < Duration::from_secs(60)
        });
        (!fresh && !app.pings_running.contains(&key)).then(|| profile.clone())
    });
    if let Some(profile) = target {
        probe_servers(ui, vec![profile]);
    }
}

fn ping_key(p: &Profile) -> u64 {
    let mut hash = DefaultHasher::new();
    foxray::config::outbound(p).to_string().hash(&mut hash);
    p.prefer_xray.hash(&mut hash);
    p.xray_outbound.as_ref().map(|x|x.to_string()).hash(&mut hash);
    hash.finish()
}

fn ping_all(ui: &AppWindow) {
    probe_servers(ui, with_app(|app| app.profiles.clone()));
}

fn probe_servers(ui: &AppWindow, requested: Vec<Profile>) {
    if diagnostics::busy() { return; }
    let (singbox, keys, profiles) = with_app(|app| {
        let mut keys = Vec::new();
        let mut profiles = Vec::new();
        for profile in requested {
            let key = ping_key(&profile);
            if !app.pings_running.insert(key) {
                continue;
            }
            // Пока идёт повторная проверка — показываем прошлый результат, без мигания «…».
            app.pings.entry(key).or_insert(Ping::Running);
            keys.push(key);
            profiles.push(profile);
        }
        (store::singbox_path(&app.store.dir), keys, profiles)
    });
    if profiles.is_empty() {
        return;
    }
    ui.set_servers_pinging(true);
    refresh_servers(ui);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = match singbox {
            Some(singbox) => server_probe::batch(&singbox, &profiles, |index, delay| {
                let key = keys[index];
                let _ = weak.upgrade_in_event_loop(move |ui| finish_ping(&ui, key, delay));
            }),
            None => Err(format!("Не найден {}", store::SINGBOX_EXE)),
        };
        if let Err(error) = result {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                with_app(|app| app.log.system(LogKind::Warning, "Серверы", error));
                for key in keys {
                    if with_app(|app|app.pings_running.contains(&key)) {finish_ping(&ui, key, None);}
                }
            });
        }
    });
}

fn finish_ping(ui: &AppWindow, key: u64, delay: Option<u32>) {
    let running = with_app(|app| {
        app.pings_running.remove(&key);
        app.pings.insert(key, delay.map_or(Ping::Fail, Ping::Ok));
        if app.settings.selected.and_then(|i| app.profiles.get(i)).is_some_and(|p| ping_key(p) == key) {
            app.last_home_ping = Some((key, Instant::now()));
            if app.conn_state == 2 { app.history.ping(delay); }
        }
        !app.pings_running.is_empty()
    });
    ui.set_servers_pinging(running);
    refresh_servers(ui);
    refresh_home(ui);
}

/// Список с группами: «Мои» и по подпискам.
/// Флаг в начале имени (🇩🇪 Германия) → («DE», «Германия»). Без флага — («», имя).
fn split_flag(name: &str) -> (String, String) {
    let mut it = name.trim_start().chars();
    let (a, b) = (it.next(), it.next());
    let reg = |c: Option<char>| c.map(|c| c as u32).filter(|u| (0x1F1E6..=0x1F1FF).contains(u));
    match (reg(a), reg(b)) {
        (Some(x), Some(y)) => {
            let code: String = [x, y].iter().map(|u| char::from_u32('A' as u32 + (u - 0x1F1E6)).unwrap()).collect();
            (code, it.as_str().trim_start().to_string())
        }
        _ => (String::new(), name.to_string()),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// «только что», «5 мин назад», «3 ч назад», «12.11».
fn ago(t: u64, now: u64) -> String {
    let d = now.saturating_sub(t);
    match d {
        0..=59 => "только что".into(),
        60..=3599 => format!("{} мин назад", d / 60),
        3600..=86399 => format!("{} ч назад", d / 3600),
        _ => subs::short_date(t, now),
    }
}

/// Ключ группы «Избранное» (у подписок ключ — их ссылка, у своих серверов — «»).
const FAV_KEY: &str = "*fav";

/// Избранные: подтянуть имя и адрес к текущим (сервер переименовали или подписка сменила адрес).
fn heal_favorites(app: &mut App) {
    let mut changed = false;
    for f in &mut app.settings.favorites {
        if let Some(p) = app.profiles.iter().find(|p| f.matches(p)) {
            let now = store::Favorite::of(p);
            if *f != now {
                *f = now;
                changed = true;
            }
        }
    }
    if changed {
        let _ = app.store.save_settings(&app.settings);
    }
}

fn is_favorite(app: &App, p: &Profile) -> bool {
    app.settings.favorites.iter().any(|f| f.matches(p))
}

fn refresh_servers(ui: &AppWindow) {
    with_app(|app| {
        heal_favorites(app);
        let now = unix_now();
        let known: HashSet<&str> = app.settings.subscriptions.iter().map(|s| s.url.as_str()).collect();
        // (ключ, название, подписка)
        let mut groups: Vec<(String, String, Option<&Subscription>)> =
            vec![(FAV_KEY.into(), "Избранное".into(), None), (String::new(), "Серверы".into(), None)];
        for s in &app.settings.subscriptions {
            groups.push((s.url.clone(), s.name.clone(), Some(s)));
        }
        let q = &app.search;
        let mut rows = Vec::new();
        for (key, title, sub) in groups {
            let fav_group = key == FAV_KEY;
            let members: Vec<usize> = app
                .profiles
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    if fav_group {
                        return is_favorite(app, p);
                    }
                    match p.sub.as_deref() {
                        Some(u) if known.contains(u) => u == key,
                        _ => key.is_empty(),
                    }
                })
                .filter(|(_, p)| q.is_empty() || p.name.to_lowercase().contains(q) || p.server.to_lowercase().contains(q))
                .map(|(i, _)| i)
                .collect();
            // Пустое «Избранное» не показываем; пустые «Серверы» — если есть подписки; при поиске — любые пустые.
            // Подписку без серверов (ошибка) показываем — чтобы её было видно и можно было удалить.
            if members.is_empty() && (fav_group || !q.is_empty() || (key.is_empty() && !known.is_empty())) {
                continue;
            }
            let collapsed = app.collapsed.contains(&key);
            // Подпись под названием подписки: срок и когда обновлялась (или ошибка).
            let (gsub, busy, bad) = match sub {
                None => (String::new(), false, false),
                Some(s) => {
                    let info = app.sub_info.get(&s.url).cloned().unwrap_or_default();
                    if info.starts_with("обновляется") {
                        ("обновляется…".to_string(), true, false)
                    } else if info.starts_with("не обновилась") {
                        (info, false, true)
                    } else {
                        let mut parts = Vec::new();
                        if let Some(e) = s.expire {
                            parts.push(if e < now { "срок истёк".to_string() } else { format!("до {}", subs::short_date(e, now)) });
                        }
                        if s.updated > 0 {
                            parts.push(format!("обновлено {}", ago(s.updated, now)));
                        }
                        (parts.join(" · "), false, false)
                    }
                }
            };
            rows.push(Row {
                kind: 0,
                title: format!("{title} · {}", members.len()).into(),
                sub: gsub.into(),
                count: members.len() as i32,
                key: key.clone().into(),
                collapsed,
                refreshable: sub.is_some(),
                fav: fav_group,
                busy,
                bad,
                first: true,
                last: collapsed || members.is_empty(),
                ..Default::default()
            });
            if collapsed {
                continue;
            }
            let n = members.len();
            for (k, i) in members.into_iter().enumerate() {
                let p = &app.profiles[i];
                let (ping, ping_state) = match app.pings.get(&ping_key(p)) {
                    None => (String::new(), 0),
                    Some(Ping::Running) => ("…".into(), 4),
                    Some(Ping::Ok(ms)) => (format!("{ms} мс"), if *ms < 150 { 1 } else { 2 }),
                    Some(Ping::Fail) => ("нет".into(), 3),
                };
                let (code, name) = split_flag(&p.name);
                rows.push(Row {
                    kind: 1,
                    title: name.into(),
                    code: code.into(),
                    sub: format!("{} · {}{}", short_proto(p), p.server, if foxray::xray::enabled(p) {" · Xray"} else {""}).into(),
                    xray: foxray::xray::enabled(p),
                    native_xray: p.xray_outbound.is_some(),
                    can_xray: matches!(&p.proto, Proto::Vless(v) if !matches!(&v.security, Security::None)) && p.xray_outbound.is_none(),
                    badge: short_proto(p).into(),
                    ping: ping.into(),
                    ping_state,
                    selected: app.settings.selected == Some(i),
                    index: i as i32,
                    key: key.clone().into(),
                    fav: is_favorite(app, p),
                    last: k + 1 == n,
                    ..Default::default()
                });
            }
        }
        ui.set_no_servers(app.profiles.is_empty() && app.settings.subscriptions.is_empty());
        // Do not recreate Slint's ServerRow instances after each asynchronous ping.
        // Destroying the hovered row resets its TouchArea and closes its popup.
        if !patch_server_rows(&ui.get_rows(), &rows) {
            ui.set_rows(ModelRc::new(VecModel::from(rows)));
        }
    });
}

/// Preserve row instances during ping-only updates, including duplicate favorite rows.
fn patch_server_rows(model: &ModelRc<Row>, rows: &[Row]) -> bool {
    let Some(model) = model.as_any().downcast_ref::<VecModel<Row>>() else { return false };
    if model.row_count() != rows.len() { return false; }
    // First check the whole shape; do not partly mutate the old list if it changed.
    for (i, row) in rows.iter().enumerate() {
        let Some(mut old) = model.row_data(i) else { return false };
        old.ping = row.ping.clone();
        old.ping_state = row.ping_state;
        // A group's "updated X minutes ago" label may also change during a ping.
        if row.kind == 0 && old.kind == 0 { old.sub = row.sub.clone(); }
        if old != *row { return false; }
    }
    for (i, row) in rows.iter().enumerate() {
        if model.row_data(i).as_ref() != Some(row) {
            model.set_row_data(i, row.clone());
        }
    }
    true
}

#[cfg(test)]
mod server_row_tests {
    use super::*;

    fn server(index: i32, key: &str) -> Row {
        Row { kind: 1, index, key: key.into(), title: format!("Server {index}").into(),
            ..Default::default() }
    }

    #[test]
    fn ping_updates_keep_model_and_other_rows() {
        let original = vec![Row { kind: 0, key: "fav".into(), ..Default::default() },
            server(7, "fav"), server(7, ""), server(8, "")];
        let model = ModelRc::new(VecModel::from(original.clone()));
        let mut next = original.clone();
        // Frequent updates must retain the model and update both instances.
        for delay in 1..=100 {
            for i in [1, 2] {
                next[i].ping = delay.to_string().into();
                next[i].ping_state = 1;
            }
            assert!(patch_server_rows(&model, &next));
            assert_eq!(model.row_data(1).unwrap().ping, next[1].ping);
            assert_eq!(model.row_data(2).unwrap().ping, next[2].ping);
            assert!(model.row_data(3).unwrap() == original[3]);
        }
    }

    #[test]
    fn changed_membership_requires_rebuild_without_partial_mutation() {
        let original = vec![server(1, ""), server(2, "")];
        let model = ModelRc::new(VecModel::from(original.clone()));
        let mut next = original.clone();
        next[0].ping = "42".into();
        next[1].index = 3;
        assert!(!patch_server_rows(&model, &next));
        assert!(model.row_data(0).unwrap() == original[0]);
        assert!(!patch_server_rows(&model, &next[..1]));
    }
}

fn short_proto(p: &Profile) -> &'static str {
    if p.xray_outbound.as_ref().is_some_and(|v| v["streamSettings"]["network"]=="xhttp") {return "XHTTP";}
    match &p.proto {
        Proto::Vless(v) => match v.security {
            Security::Reality { .. } => "Reality",
            Security::Tls { .. } => "VLESS TLS",
            Security::None => "VLESS",
        },
        Proto::Hysteria2(_) => "Hy2",
    }
}

/// Ключ выбранного сервера — чтобы найти его снова после изменений списка.
fn selected_key(app: &App) -> Option<(String, String, u16)> {
    let p = app.profiles.get(app.settings.selected?)?;
    Some((p.name.clone(), p.server.clone(), p.port))
}

fn reselect(app: &mut App, key: Option<(String, String, u16)>) {
    let found = key.and_then(|(n, s, port)| {
        app.profiles
            .iter()
            .position(|p| p.name == n && p.server == s && p.port == port)
            .or_else(|| app.profiles.iter().position(|p| p.server == s && p.port == port))
    });
    app.settings.selected = found.or(if app.profiles.is_empty() { None } else { Some(0) });
}

fn save_all(app: &App) {
    let _ = app.store.save_profiles(&app.profiles);
    let _ = app.store.save_settings(&app.settings);
}

// ---------------------------------------------------------------------
// Подключение
// ---------------------------------------------------------------------

/// state: 0 выкл, 1 подключение, 2 подключено, 3 ошибка. detail — подробность/текст ошибки.
fn set_conn(ui: &AppWindow, state: i32, detail: Option<String>) {
    let (lan, server, guarded) = with_app(|app| {
        (
            app.settings.lan_bypass,
            app.settings.selected.and_then(|i| app.profiles.get(i)).map(|p| p.name.clone()).unwrap_or_default(),
            app.restart_guard.is_some(),
        )
    });
    update_jumplist(state == 1 || state == 2 || guarded);
    let (title, mut sub) = match state {
        2 => ("Подключено", if lan { "TUN · локальная сеть напрямую" } else { "TUN · весь трафик через туннель" }.to_string()),
        1 => ("Подключение…", detail.unwrap_or(server)),
        3 => ("Ошибка", detail.unwrap_or_default()),
        _ => ("Отключено", "всё идёт напрямую".into()),
    };
    if guarded {
        if !sub.is_empty() {
            sub.push_str(" · ");
        }
        sub.push_str("Сеть заблокирована");
    }
    let network_changed = ui.get_state() != state || ui.get_restart_guard_active() != guarded;
    ui.set_state(state);
    ui.set_restart_guard_active(guarded);
    if network_changed {
        network_info::reset(ui);
    }
    network_info::refresh_internal_ip(ui);
    ui.set_status_title(title.into());
    ui.set_status_sub(sub.clone().into());
    with_app(|app| {
        app.conn_state = state;
        if state == 3 {
            app.log.system(LogKind::Error, "VPN", sub);
        }
        if state == 2 {
            app.connected_at.get_or_insert_with(Instant::now);
        } else {
            app.connected_at = None;
        }
    });
    if state == 2 {
        ui.set_uptime("00:00:00".into());
    }
    refresh_routes(ui);
    refresh_tray();
    if network_changed && matches!(state, 0 | 2) {
        network_info::start(ui);
    }
}

fn connect(ui: &AppWindow) {
    connect_impl(ui, false);
}

fn connect_impl(ui: &AppWindow, apply_rules: bool) {
    let (arm_guard, guarded) = with_app(|app| {
        let guarded = app.restart_guard.is_some();
        (cfg!(any(windows, target_os = "linux")) && apply_rules && app.runner.is_some() && !guarded, guarded)
    });
    let protected_restart = arm_guard || guarded;
    // Zapret включён — его домены и Discord идут «напрямую», к zapret.
    let zap_list = zap::routing_list();
    let prepared = with_app(|app| -> Result<_, String> {
        let idx = app.settings.selected.ok_or("Выбери сервер на вкладке «Серверы»")?;
        let profile = app.profiles.get(idx).ok_or("Выбери сервер на вкладке «Серверы»")?.clone();
        let singbox = store::singbox_path(&app.store.dir).ok_or_else(|| {
            format!("Не найден {} в папке {}", store::SINGBOX_EXE, app.store.dir.display())
        })?;

        // rules.json — источник истины (его могли поправить в блокноте).
        let rules_path = app.store.rules_path();
        if rules_path.exists() {
            match Rules::load(&rules_path.to_string_lossy()) {
                Ok(r) => app.rules = r,
                Err(e) => push_log(app, format!("foxray: rules.json не прочитан — {e}")),
            }
        }
        let mut settings = Settings {
            lan_bypass: app.settings.lan_bypass,
            remote_direct: app.settings.remote_direct,
            rule_set_dir: Some(app.store.dir.join("rulesets")),
            server_ips: if guarded {
                // Системный DNS в этот момент тоже заблокирован.
                let (host, ips) = &app.resolved_server;
                if *host == profile.server { ips.clone() } else { Vec::new() }
            } else {
                foxray::config::resolve_server(&profile.server, profile.port)
            },
            custom_dns: app.settings.custom_dns.then(|| app.settings.dns_address.clone()),
            local_dns: foxray::config::linux_upstream_dns(),
            ..Default::default()
        };
        settings.log_level = "info".into(); // Идентификаторы процессов для журнала соединений.
        let rules = match &zap_list {
            Some(l) => {
                let mut r = app.rules.clone();
                r.lists.insert(0, l.clone());
                r
            }
            None => app.rules.clone(),
        };
        let (mut cfg, errors) = build_config(&profile, &settings, &rules);
        let sidecar = if foxray::xray::enabled(&profile) {
            let exe=foxray::xray::path(&app.store.dir).ok_or("Ядро Xray не найдено. Поместите его в xray-core рядом с sing-box.")?;
            let core=foxray::xray::start(&exe,std::slice::from_ref(&profile))?;
            foxray::xray::configure_tun(&mut cfg,core.singbox_outbound(),&exe)?;
            Some(core)
        } else {None};
        for e in errors {
            push_log(app, format!("foxray: пропущено в списках — {e}"));
        }
        Ok((singbox, app.store.config_path(), settings, profile.server, cfg, sidecar))
    }).and_then(|(singbox, config_path, settings, server, cfg, sidecar)| {
        std::fs::write(&config_path, serde_json::to_string_pretty(&cfg).unwrap())
            .map_err(|e| format!("Не удалось записать config.json: {e}"))?;
        let guard = if arm_guard {
            Some(RestartGuard::start().map_err(|e| format!("Защита при переподключении: {e}"))?)
        } else {
            None
        };
        Ok((singbox, config_path, settings, server, guard, sidecar))
    });
    refresh_rules(ui);
    refresh_home(ui);

    let (singbox, config_path, settings, server, guard, sidecar) = match prepared {
        Ok(x) => x,
        Err(e) => {
            if apply_rules {
                with_app(|app| app.log.system(LogKind::Error, "Правила", e.clone()));
                refresh_log(ui);
                show_toast(ui, e);
                return;
            }
            with_app(|app| app.want_connected = false);
            return set_conn(ui, 3, Some(e));
        }
    };
    monitor::stop(ui);
    network_info::reset(ui);
    if let Some(guard) = guard {
        with_app(|app| {
            app.restart_guard = Some(guard);
            app.log.system(LogKind::System, "Защита VPN", "Исходящий трафик приостановлен для применения правил".into());
        });
    }
    if apply_rules {
        stop_connection(ui);
    }
    let run_id = with_app(|app| {
        app.want_connected = true;
        app.retry_timer.stop();
        app.resolved_server = (server.clone(), settings.server_ips.clone());
        app.log.begin_run();
        app.run_id += 1;
        app.run_id
    });
    let api_port = settings.api_port;
    let mut server_ips = settings.server_ips;
    if let Ok(ip) = server.parse::<std::net::IpAddr>() {
        server_ips.push(ip);
    }
    zap::set_server_ips(ui, server_ips);

    // Linux: sing-box нужно право управлять сетью (TUN), а systemd-resolved — разрешение
    // настраивать DNS без пароля. Всё — одним окном пароля, обычно один раз.
    #[cfg(target_os = "linux")]
    {
        use foxray::sys::tun_rights;
        let caps = tun_rights::has(&singbox) == Some(false);
        let dns = tun_rights::dns_rule_needed();
        if caps || dns {
            with_app(|app| push_log(app, "foxray: выдаю sing-box права на сеть и DNS (pkexec)…".into()));
            if let Err(e) = tun_rights::grant(&singbox, caps, dns) {
                if caps {
                    with_app(|app| app.want_connected = false);
                    return set_conn(ui, 3, Some(e));
                }
                // Без правила DNS VPN работает, просто система будет спрашивать пароль.
                with_app(|app| push_log(app, format!("foxray: правило DNS не поставлено — {e}")));
            }
        }
    }

    let weak = ui.as_weak();
    let result = Runner::start_confirmed(&singbox, &config_path, api_port, protected_restart, move |ev| {
        on_runner_event(weak.clone(), run_id, ev);
    });
    match result {
        Ok(r) => {
            with_app(|app| {
                app.runner = Some(r.with_xray(sidecar));
                app.conns.api_port = api_port;
            });
            reset_speed(ui);
            set_conn(ui, 1, None);
            if apply_rules && !protected_restart {
                show_toast(ui, "Правила применены");
            }
        }
        Err(e) => {
            let error = format!("Не удалось запустить sing-box: {e}");
            if protected_restart {
                schedule_retry(ui, error);
            } else {
                set_conn(ui, 3, Some(error));
            }
        }
    }
}

fn disconnect(ui: &AppWindow) {
    network_info::reset(ui);
    stop_connection(ui);
    release_restart_guard("Временная блокировка снята вручную");
    set_conn(ui, 0, None);
}

fn release_restart_guard(message: &str) -> bool {
    let guard = with_app(|app| app.restart_guard.take());
    if guard.is_none() {
        return false;
    }
    drop(guard);
    with_app(|app| app.log.system(LogKind::System, "Защита VPN", message.into()));
    true
}

fn stop_connection(ui: &AppWindow) {
    let runner = with_app(|app| {
        app.history.end(false);
        app.run_id += 1; // события старого запуска больше не интересны
        app.apply_timer.stop();
        app.retry_timer.stop();
        app.want_connected = false;
        app.retry = 0;
        app.runner.take()
    });
    conns::vpn_stopped();
    if let Some(r) = runner {
        r.stop();
    }
    reset_speed(ui);
}

fn reconnect(ui: &AppWindow) {
    connect_impl(ui, true);
}

thread_local! {
    static JUMP_STATE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Меню на кнопке в панели задач: «Подключить» или «Отключить» — по текущему состоянию.
fn update_jumplist(connected: bool) {
    if JUMP_STATE.with(|c| c.replace(Some(connected))) == Some(connected) {
        return;
    }
    #[cfg(windows)]
    {
        std::thread::spawn(move || {
            let Ok(exe) = std::env::current_exe() else { return };
            let _ = jumplist::set_tasks(&exe, connected);
        });
    }
}

/// Вызывается из фоновых потоков — переносим обработку в поток интерфейса.
fn on_runner_event(weak: Weak<AppWindow>, run_id: u64, ev: Event) {
    let _ = slint::invoke_from_event_loop(move || {
        let Some(ui) = weak.upgrade() else { return };
        let current = with_app(|app| app.run_id == run_id);
        match ev {
            _ if !current => {}
            Event::Log(line) if is_log_noise(&line) => {}
            Event::Log(line) => with_app(|app| app.log.singbox(&line)),
            Event::Started => {
                with_app(|app| {
                    let name = app.settings.selected.and_then(|i| app.profiles.get(i))
                        .map(|p| p.name.as_str()).unwrap_or("VPN");
                    app.speeds = Default::default();
                    app.history.begin(if name.contains("://") { "VPN".into() } else { name.chars().take(80).collect() });
                });
                let was_guarded = release_restart_guard("Туннель запущен, временная блокировка снята");
                with_app(|app| app.retry = 0);
                set_conn(&ui, 2, None);
                if was_guarded {
                    show_toast(&ui, "Правила применены");
                }
            }
            Event::Traffic { up, down } => {
                with_app(|app| {
                    app.history.peak(down, up);
                    app.speeds.show(&ui, down, up);
                });
            }
            Event::Stats { down_total, up_total, conns, list } => {
                let xray_failed=with_app(|app| app.runner.as_mut().is_some_and(|r| r.xray_failed()));
                if xray_failed {
                    with_app(|app|app.log.system(LogKind::Error,"Xray","Ядро Xray завершилось. Туннель сохранён, переподключитесь.".into()));
                    show_toast(&ui,"Xray завершился; переподключитесь");
                }
                let zap = conns::ZapMatch::current();
                ui.set_conns(conns_text(conns).into());
                with_app(|app| {
                    app.history.sample(down_total, up_total, &list, &zap);
                    app.log.snapshot(&list, |conn| {
                        let (_, route) = zap.classify(conn);
                        if route == "?" { "Маршрут неизвестен".into() } else { format!("Маршрут · {route}") }
                    });
                    traffic::update(&ui, down_total, up_total);
                    app.conns.home = list;
                });
                refresh_routes(&ui);
            }
            Event::Stopped(err) => {
                conns::vpn_stopped();
                with_app(|app| app.history.end(err.is_some()));
                with_app(|app| app.runner = None);
                reset_speed(&ui);
                match err {
                    None => set_conn(&ui, 0, None),
                    Some(e) => schedule_retry(&ui, explain(&e)),
                }
            }
        }
    });
}

/// sing-box упал, а пользователь VPN не выключал — пробуем снова: 3, 5, 10, 20, 30 с.
fn schedule_retry(ui: &AppWindow, err: String) {
    const DELAYS: [u64; 5] = [3, 5, 10, 20, 30];
    let attempt = with_app(|app| {
        if !app.want_connected || app.retry as usize >= DELAYS.len() {
            app.want_connected = false;
            return None;
        }
        app.retry += 1;
        Some(app.retry)
    });
    let Some(n) = attempt else {
        return set_conn(ui, 3, Some(err));
    };
    let delay = DELAYS[n as usize - 1];
    with_app(|app| app.log.system(LogKind::Warning, "VPN",
        format!("Обрыв ({err}), повтор {n}/{} через {delay} с", DELAYS.len())));
    set_conn(ui, 1, Some(format!("Обрыв — повтор {n} из {} через {delay} с", DELAYS.len())));
    let weak = ui.as_weak();
    with_app(|app| {
        app.retry_timer.start(TimerMode::SingleShot, Duration::from_secs(delay), move || {
            if let Some(ui) = weak.upgrade() {
                if with_app(|app| app.want_connected && app.runner.is_none()) {
                    connect(&ui);
                }
            }
        });
    });
}

/// Автозапуск: ждём, пока сервер станет доступен (сеть поднялась), но не больше минуты.
fn wait_network_then_connect(ui: &AppWindow) {
    monitor::stop(ui);
    let target = with_app(|app| {
        let profile = app.settings.selected.and_then(|i| app.profiles.get(i)).cloned()?;
        app.want_connected = true;
        Some((profile, app.run_id))
    });
    let Some((p, run_id)) = target else { return };
    set_conn(ui, 1, Some("Жду сеть…".into()));
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            if net::ping(&p).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                if with_app(|app| app.want_connected && app.run_id == run_id && app.runner.is_none()) {
                    connect(&ui);
                }
            }
        });
    });
}

fn is_log_noise(line: &str) -> bool {
    let closed = line.contains("connection: connection upload closed")
        || line.contains("connection: connection download closed");
    closed && ["reset by peer", "forcibly closed", "broken pipe", "use of closed network connection"]
        .iter().any(|reason| line.contains(reason))
}

fn push_log(app: &mut App, line: String) {
    let (source, message) = if let Some(message) = line.strip_prefix("zapret: ") {
        ("Zapret", message)
    } else {
        ("Foxray", line.strip_prefix("foxray: ").unwrap_or(&line))
    };
    app.log.system(LogKind::System, source, message.into());
}

fn refresh_log(ui: &AppWindow) {
    let grouped = ui.get_log_grouped();
    let rows = with_app(|app| {
        app.log.dirty = false;
        let entries = app.log.visible(ui.get_log_filter(), &ui.get_log_query(), grouped);
        let mut previous = None;
        entries.into_iter().map(|entry| {
            let group = journal::group(entry);
            let header = if grouped && previous != Some(group) { group } else { "" };
            previous = Some(group);
            let subtitle = if entry.endpoint.is_empty() {
                group.to_string()
            } else {
                format!("{group} · {}", entry.endpoint)
            };
            LogRow {
                id: entry.id.to_string().into(),
                header: header.into(),
                title: entry.title.clone().into(),
                subtitle: subtitle.into(),
                time: entry.time.clone().into(),
                kind: match entry.kind { LogKind::System => 0, LogKind::Route => 1, LogKind::Warning => 2, LogKind::Error => 3 },
                label: entry.kind.label().into(),
                details: entry.details.clone().into(),
            }
        }).collect::<Vec<_>>()
    });
    ui.set_log_rows(ModelRc::new(VecModel::from(rows)));
}

/// Частые ошибки — по-человечески.
fn explain(e: &str) -> String {
    let low = e.to_lowercase();
    if low.contains("access is denied") || low.contains("operation not permitted") {
        "Нет прав администратора для TUN. Запусти Foxray от имени администратора.".into()
    } else if low.contains("address already in use") || low.contains("only one usage of each socket") {
        format!("Порт занят — возможно, запущен другой VPN-клиент (v2rayN?). {e}")
    } else if low.contains("configure tun") {
        format!("Не удалось создать TUN-адаптер — закрой другие VPN-клиенты. {e}")
    } else {
        e.to_string()
    }
}

// =====================================================================
// Редактор сервера
// =====================================================================

fn setup_editor(ui: &AppWindow) {
    let w = ui.as_weak();
    ui.on_edit_server(move |i| {
        let ui = w.unwrap();
        if with_app(|app|app.profiles.get(i as usize).is_some_and(|p| p.xray_outbound.is_some())) {
            show_toast(&ui,"Нативные параметры Xray сохраняются из подписки. Редактирование обычной ссылки недоступно.");return;
        }
        let st = with_app(|app| app.profiles.get(i as usize).map(|p| edit::EditState::from_profile(i as usize, p)));
        if let Some(st) = st {
            open_editor(&ui, st);
        }
    });

    let w = ui.as_weak();
    ui.on_new_server(move || {
        let ui = w.unwrap();
        ui.set_tab(1);
        open_editor(&ui, edit::EditState::new_server());
    });

    let w = ui.as_weak();
    ui.on_set_edit_proto(move |p| {
        let ui = w.unwrap();
        with_app(|app| {
            if let Some(st) = app.edit.as_mut() {
                st.proto = p;
                // Порт и название переносим, остальное у протоколов разное.
                if p == 1 {
                    st.values.remove("security");
                }
            }
        });
        refresh_editor(&ui);
    });

    let w = ui.as_weak();
    ui.on_edit_field(move |i, v| {
        let ui = w.unwrap();
        // Выбор (Segmented) меняет набор полей — перерисовываем; текст — нет, чтобы не сбить курсор.
        let relayout = with_app(|app| {
            let st = app.edit.as_mut()?;
            let fields = st.fields();
            let f = fields.get(i as usize)?;
            st.set(f, &v);
            Some(f.kind != 0)
        });
        if relayout == Some(true) {
            refresh_editor(&ui);
        }
    });

    let w = ui.as_weak();
    ui.on_save_server(move || {
        let ui = w.unwrap();
        let res = with_app(|app| {
            let st = app.edit.clone()?;
            Some(st.build().map(|mut p| {
                if let Some(old)=st.index.and_then(|i|app.profiles.get(i)) {p.prefer_xray=old.prefer_xray && matches!(&p.proto, Proto::Vless(_));}
                let name = p.name.clone();
                match st.index {
                    Some(i) if i < app.profiles.len() => app.profiles[i] = p,
                    _ => {
                        app.profiles.push(p);
                        app.settings.selected = Some(app.profiles.len() - 1);
                    }
                }
                save_all(app);
                app.edit = None;
                (name, st.index)
            }))
        });
        match res {
            Some(Ok((name, idx))) => {
                ui.set_servers_view(0);
                refresh_servers(&ui);
                refresh_home(&ui);
                refresh_tray();
                show_toast(&ui, format!("Сохранено: {name}"));
                // Изменили сервер, через который сейчас подключены, — переподключаемся.
                if idx.is_some() && with_app(|app| app.runner.is_some() && app.settings.selected == idx) {
                    reconnect(&ui);
                }
            }
            Some(Err(e)) => ui.set_edit_error(e.into()),
            None => {}
        }
    });
}

fn open_editor(ui: &AppWindow, st: edit::EditState) {
    ui.set_edit_new(st.index.is_none());
    with_app(|app| app.edit = Some(st));
    refresh_editor(ui);
    ui.set_servers_view(1);
}

fn refresh_editor(ui: &AppWindow) {
    with_app(|app| {
        let Some(st) = &app.edit else { return };
        let items: Vec<FieldItem> = st
            .fields()
            .iter()
            .map(|f| FieldItem {
                key: f.key.into(),
                label: f.label.into(),
                value: st.get(f.key).into(),
                kind: f.kind,
                labels: ModelRc::new(VecModel::from(
                    f.options.iter().map(|o| SharedString::from(o.1)).collect::<Vec<_>>(),
                )),
                choice: st.choice(f),
            })
            .collect();
        ui.set_edit_proto(st.proto);
        ui.set_edit_fields(ModelRc::new(VecModel::from(items)));
        ui.set_edit_error("".into());
    });
}

// =====================================================================
// Подписки
// =====================================================================

/// Обновить все подписки (only = None) или одну по url.
fn update_subs(ui: &AppWindow, only: Option<String>) {
    let list = with_app(|app| {
        let list: Vec<Subscription> = app
            .settings
            .subscriptions
            .iter()
            .filter(|s| only.as_deref().map_or(true, |u| u == s.url))
            .cloned()
            .collect();
        for s in &list {
            app.sub_info.insert(s.url.clone(), "обновляется…".into());
        }
        list
    });
    refresh_subs(ui);
    // Номер устройства для панелей с ограничением устройств — один на всю жизнь этой копии Foxray.
    let dev = with_app(|app| {
        if app.settings.hwid.is_empty() {
            app.settings.hwid = subs::new_hwid();
            let _ = app.store.save_settings(&app.settings);
        }
        subs::Device { hwid: app.settings.hwid.clone() }
    });
    for sub in list {
        let weak = ui.as_weak();
        let dev = dev.clone();
        std::thread::spawn(move || {
            let res = subs::fetch(&sub, &dev);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else { return };
                apply_sub_result(&ui, &sub, res);
            });
        });
    }
}

fn apply_sub_result(ui: &AppWindow, sub: &Subscription, res: Result<subs::Fetched, String>) {
    let msg = with_app(|app| {
        // Подписку могли удалить, пока она скачивалась.
        if !app.settings.subscriptions.iter().any(|s| s.url == sub.url) {
            return None;
        }
        Some(match res {
            Ok((list, bad, meta)) => {
                // Сведения панели: название (если своё имя не задавали) и срок действия.
                if let Some(s) = app.settings.subscriptions.iter_mut().find(|s| s.url == sub.url) {
                    s.updated = unix_now();
                    s.expire = meta.expire;
                    if let Some(t) = meta.title {
                        if s.name == Subscription::from_url(&s.url).name {
                            s.name = t;
                        }
                    }
                }
                let key = selected_key(app);
                let n = list.len();
                // Ставим новые серверы на место старых из этой подписки.
                let pos = app.profiles.iter().position(|p| p.sub.as_deref() == Some(sub.url.as_str()));
                app.profiles.retain(|p| p.sub.as_deref() != Some(sub.url.as_str()));
                let at = pos.unwrap_or(app.profiles.len()).min(app.profiles.len());
                app.profiles.splice(at..at, list);
                reselect(app, key);
                save_all(app);
                let mut info = format!("{n} {} · обновлено", plural(n, "сервер", "сервера", "серверов"));
                if bad > 0 {
                    info += &format!(" · пропущено {bad}");
                }
                app.sub_info.insert(sub.url.clone(), info);
                let name = app.settings.subscriptions.iter().find(|s| s.url == sub.url).map_or(sub.name.clone(), |s| s.name.clone());
                format!("Подписка {name}: {n} {}", plural(n, "сервер", "сервера", "серверов"))
            }
            Err(e) => {
                app.log.system(LogKind::Error, "Подписки", format!("{} — {e}", sub.name));
                app.sub_info.insert(sub.url.clone(), format!("не обновилась: {e}"));
                format!("Подписка {}: ошибка", sub.name)
            }
        })
    });
    refresh_servers(ui);
    refresh_home(ui);
    refresh_subs(ui);
    refresh_tray();
    if let Some(m) = msg {
        show_toast(ui, m);
    }
}

fn plural<'a>(n: usize, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    match (n % 10, n % 100) {
        (1, x) if x != 11 => one,
        (2..=4, x) if !(12..=14).contains(&x) => few,
        _ => many,
    }
}

fn refresh_subs(ui: &AppWindow) {
    let items: Vec<SubItem> = with_app(|app| {
        app.settings
            .subscriptions
            .iter()
            .map(|s| {
                let count = app.profiles.iter().filter(|p| p.sub.as_deref() == Some(s.url.as_str())).count();
                let info = app
                    .sub_info
                    .get(&s.url)
                    .cloned()
                    .unwrap_or_else(|| format!("{count} {}", plural(count, "сервер", "сервера", "серверов")));
                SubItem { name: s.name.clone().into(), info: info.into() }
            })
            .collect()
    });
    ui.set_subs(ModelRc::new(VecModel::from(items)));
}

// =====================================================================
// Правила
// =====================================================================

fn action_to_idx(a: Action) -> i32 {
    match a {
        Action::Proxy => 0,
        Action::Direct => 1,
        Action::Block => 2,
        Action::Zapret => 3,
    }
}

fn idx_to_action(i: i32) -> Action {
    match i {
        1 => Action::Direct,
        2 => Action::Block,
        _ => Action::Proxy,
    }
}

fn summary(l: &RuleList, zapret_on: bool) -> String {
    if l.entries.is_empty() {
        return "пусто".into();
    }
    if l.action == Action::Zapret && !zapret_on {
        return "zapret выключен".into();
    }
    // Наборы показываем по названию сервиса, Telegram (домены + IP) — один раз.
    let mut names: Vec<String> = Vec::new();
    for e in &l.entries {
        let name = geo::service_of(e).map_or_else(|| e.clone(), |sv| sv.name.to_string());
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let n = names.len();
    let first: Vec<&str> = names.iter().take(2).map(|s| s.as_str()).collect();
    format!(
        "{n} {} · {}{}",
        plural(n, "запись", "записи", "записей"),
        first.join(", "),
        if n > 2 { "…" } else { "" }
    )
}

thread_local! {
    /// Раскрыт ли блок «Из сборки zapret» в списке «Через zapret».
    static ZAP_BUILD_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Домены из файлов сборки zapret (Flowseal) — показываем в «Через zapret» только для чтения.
fn zapret_build_domains(app_dir: &Path) -> Vec<String> {
    let dir = foxray::zapret::dir(app_dir);
    if foxray::zapret::installed(&dir) {
        foxray::zapret::domains(&dir)
    } else {
        Vec::new()
    }
}

fn refresh_rules(ui: &AppWindow) {
    let zapret_on = zap::routing_active();
    ui.set_zapret_routing(zapret_on);
    with_app(|app| {
        if app.list_sel.map_or(false, |s| s >= app.rules.lists.len()) {
            app.list_sel = None;
        }
        // Две карточки: базовые списки и свои.
        let mut base: Vec<RuleCard> = Vec::new();
        let mut own: Vec<RuleCard> = Vec::new();
        for (i, l) in app.rules.lists.iter().enumerate() {
            let c = RuleCard {
                name: l.name.clone().into(),
                builtin: l.builtin,
                action: action_to_idx(l.action),
                enabled: l.enabled,
                summary: summary(l, zapret_on).into(),
                index: i as i32,
                last: false,
            };
            if l.builtin { base.push(c) } else { own.push(c) }
        }
        for v in [&mut base, &mut own] {
            if let Some(c) = v.last_mut() {
                c.last = true;
            }
        }
        ui.set_rule_cards(ModelRc::new(VecModel::from(base)));
        ui.set_rule_cards_own(ModelRc::new(VecModel::from(own)));
        ui.set_list_sel(app.list_sel.map(|s| s as i32).unwrap_or(-1));
        ui.set_list_draft(app.list_draft.is_some());
        ui.set_list_can_save(app.list_draft.as_ref().is_some_and(|l| {
            !l.name.trim().is_empty() && !l.entries.is_empty()
        }));
        match editor_list(app) {
            Some(l) => {
                if ui.get_list_name().trim() != l.name {
                    ui.set_list_name(l.name.clone().into());
                }
                ui.set_list_builtin(l.builtin);
                ui.set_list_enabled(l.enabled);
                ui.set_list_action(action_to_idx(l.action));
                let dir = app.store.dir.join("rulesets");
                let zap_list = l.action == Action::Zapret;
                let entries: Vec<EntryItem> = l
                    .entries
                    .iter()
                    .map(|e| match (parse_entry(e), describe(e)) {
                        // Что zapret не умеет — помечаем.
                        (Ok(Entry::Process(_) | Entry::ProcessPath(_)), _) if zap_list => EntryItem {
                            text: e.clone().into(),
                            kind: "программы через zapret не работают — пропущено".into(),
                            icon: 3,
                            ..Default::default()
                        },
                        (Ok(Entry::Keyword(_) | Entry::Port(_)), _) if zap_list => EntryItem {
                            text: e.clone().into(),
                            kind: "слово zapret не понимает — пропущено".into(),
                            icon: 3,
                            ..Default::default()
                        },
                        (Ok(Entry::Cidr(_)), Ok(k)) if zap_list => EntryItem {
                            text: e.clone().into(),
                            kind: format!("{k} · не во всех стратегиях").into(),
                            icon: 2,
                            ..Default::default()
                        },
                        (Ok(Entry::Geosite(t) | Entry::Geoip(t)), Ok(k)) => {
                            let status = app.set_status.get(&t).cloned().or_else(|| {
                                (!geo::is_ready(&dir, &t)).then(|| "не скачан".to_string())
                            });
                            let failed = status.as_deref().map_or(false, |x| x.starts_with("не скачался"));
                            let title = geo::service_of(e).map_or_else(|| e.clone(), |sv| sv.name.to_string());
                            let mut kind = format!("{k} · {}", foxray::rules::entry_name(&t));
                            if let Some(st) = status {
                                kind = format!("{kind} · {st}");
                            }
                            EntryItem { text: title.into(), kind: kind.into(), icon: if failed { 3 } else { 4 }, ..Default::default() }
                        }
                        (Ok(kind), Ok(k)) => EntryItem {
                            text: e.clone().into(),
                            kind: k.into(),
                            icon: match kind {
                                Entry::Process(_) | Entry::ProcessPath(_) => 0,
                                Entry::Cidr(_) | Entry::Port(_) => 2,
                                _ => 1,
                            },
                            ..Default::default()
                        },
                        (_, Err(err)) | (Err(err), _) => {
                            EntryItem { text: e.clone().into(), kind: err.into(), icon: 3, ..Default::default() }
                        }
                    })
                    .collect();
                let mut entries = entries;
                // «Через zapret»: ниже своих записей — домены сборки zapret (свёрнуто, без крестика).
                if zap_list {
                    let build = zapret_build_domains(&app.store.dir);
                    if !build.is_empty() {
                        let open = ZAP_BUILD_OPEN.with(|c| c.get());
                        entries.push(EntryItem {
                            text: format!("Из сборки zapret · {}", build.len()).into(),
                            kind: if open { "свернуть" } else { "показать" }.into(),
                            icon: 5,
                            ..Default::default()
                        });
                        if open {
                            for d in build {
                                let (text, kind) = match d.strip_prefix("full:") {
                                    Some(x) => (x.to_string(), "только домен"),
                                    None => (d, "домен + поддомены"),
                                };
                                entries.push(EntryItem { text: text.into(), kind: kind.into(), icon: 6, ..Default::default() });
                            }
                        }
                    }
                }
                // Углы карточек: свои записи — одна карточка, «Из сборки zapret» — другая.
                let n_own = entries.iter().take_while(|e| e.icon < 5).count();
                if n_own > 0 {
                    entries[0].first = true;
                    entries[n_own - 1].last = true;
                }
                if let Some(e) = entries.last_mut() {
                    if e.icon >= 5 {
                        e.last = true;
                    }
                }
                ui.set_entries(ModelRc::new(VecModel::from(entries)));
            }
            None => {
                if ui.get_rules_view() == 1 {
                    ui.set_rules_view(0);
                }
                ui.set_entries(ModelRc::new(VecModel::from(Vec::<EntryItem>::new())));
            }
        }
        ui.set_final_action(if app.rules.final_action == Action::Direct { 1 } else { 0 });
    });
}

/// Скачать наборы из всех списков, которых нет или которые старше недели (force — все).
/// После скачивания при активном подключении правила применяются заново.
fn update_sets(ui: &AppWindow, force: bool) {
    let (dir, todo) = with_app(|app| {
        let dir = app.store.dir.join("rulesets");
        let todo: Vec<String> = app
            .rules
            .set_tags()
            .into_iter()
            .filter(|t| force || geo::needs_update(&dir, t))
            .filter(|t| app.set_status.get(t).map_or(true, |s| s != "скачивается…"))
            .collect();
        for t in &todo {
            app.set_status.insert(t.clone(), "скачивается…".into());
        }
        (dir, todo)
    });
    if todo.is_empty() {
        return;
    }
    refresh_rules(ui);
    for tag in todo {
        let weak = ui.as_weak();
        let dir = dir.clone();
        std::thread::spawn(move || {
            let res = geo::download(&dir, &tag);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else { return };
                let was_ready = with_app(|app| match &res {
                    Ok(()) => app.set_status.remove(&tag).is_some(),
                    Err(e) => {
                        app.log.system(LogKind::Warning, "Правила", format!("Набор {} не скачался — {e}", foxray::rules::entry_name(&tag)));
                        // старый файл (если был) продолжает работать
                        let st = if geo::is_ready(&dir, &tag) { "не обновился" } else { "не скачался" };
                        app.set_status.insert(tag.clone(), st.into());
                        false
                    }
                });
                refresh_rules(&ui);
                if res.is_ok() && was_ready {
                    rules_changed(&ui, true); // если подключены — применится через 1.5 с
                }
            });
        });
    }
}

/// Сохранить rules.json и (если подключены и apply) переподключиться через 1.5 с.
fn rules_changed(ui: &AppWindow, apply: bool) {
    if let Err(error) = with_app(|app| app.rules.save(&app.store.rules_path().to_string_lossy())) {
        report_rules_error(ui, error);
        return;
    }
    rules_saved(ui, apply);
}

fn rules_saved(ui: &AppWindow, apply: bool) {
    refresh_routes(ui);
    zap::user_list_changed(ui);
    let weak = ui.as_weak();
    with_app(|app| {
        if apply && (app.runner.is_some() || app.restart_guard.is_some()) {
            app.apply_timer.start(TimerMode::SingleShot, Duration::from_millis(1500), move || {
                if let Some(ui) = weak.upgrade() {
                    if with_app(|app| app.runner.is_some() || app.restart_guard.is_some()) {
                        connect_impl(&ui, true);
                    }
                }
            });
        }
    });
}

fn report_rules_error(ui: &AppWindow, error: String) {
    with_app(|app| app.log.system(LogKind::Error, "Правила", error.clone()));
    refresh_log(ui);
    show_toast(ui, error);
}

fn editor_list(app: &App) -> Option<&RuleList> {
    app.list_draft.as_ref().or_else(|| app.list_sel.and_then(|i| app.rules.lists.get(i)))
}

fn with_list<R>(f: impl FnOnce(&mut RuleList) -> R) -> Option<R> {
    with_app(|app| {
        app.list_draft.as_mut().or_else(|| app.list_sel.and_then(|i| app.rules.lists.get_mut(i))).map(f)
    })
}

fn editor_changed(ui: &AppWindow, apply: bool, entries_changed: bool) {
    let draft = with_app(|app| app.list_draft.is_some());
    if !draft {
        rules_changed(ui, apply);
    }
    refresh_rules(ui);
    if !draft && entries_changed {
        update_sets(ui, false);
    }
}

fn setup_rules(ui: &AppWindow) {
    let w = ui.as_weak();
    ui.on_open_list(move |i| {
        let ui = w.unwrap();
        with_app(|app| {
            app.list_draft = None;
            app.list_sel = Some(i as usize);
        });
        ui.set_list_name("".into());
        ui.set_list_from_home(false);
        refresh_rules(&ui);
        ui.set_rules_view(1);
    });

    let w = ui.as_weak();
    ui.on_add_list(move || {
        let ui = w.unwrap();
        with_app(|app| {
            app.list_draft = Some(RuleList {
                name: NEW_LIST_NAME.into(),
                builtin: false,
                enabled: true,
                action: Action::Direct,
                entries: Vec::new(),
            });
            app.list_sel = None;
        });
        ui.set_list_name("".into());
        ui.set_list_from_home(false);
        refresh_rules(&ui);
        ui.set_rules_view(1);
    });

    let w = ui.as_weak();
    ui.on_close_rule_editor(move || {
        let ui = w.unwrap();
        with_app(|app| {
            app.list_draft = None;
            app.list_sel = None;
        });
        ui.set_rules_view(0);
        ui.set_list_from_home(false);
    });

    let w = ui.as_weak();
    ui.on_save_list(move || {
        let ui = w.unwrap();
        let result = with_app(|app| {
            let Some(draft) = app.list_draft.as_ref() else { return Ok(None) };
            if !app.rules.save_new_list(&app.store.rules_path().to_string_lossy(), draft)? {
                return Ok(None);
            }
            let enabled = draft.enabled;
            app.list_draft = None;
            app.list_sel = Some(app.rules.lists.len() - 1);
            Ok::<_, String>(Some(enabled))
        });
        match result {
            Ok(Some(enabled)) => {
                rules_saved(&ui, enabled);
                refresh_rules(&ui);
                update_sets(&ui, false);
                show_toast(&ui, "Список сохранён");
            }
            Ok(None) => {},
            Err(error) => report_rules_error(&ui, error),
        }
    });

    let w = ui.as_weak();
    ui.on_card_enabled(move |i, on| {
        let ui = w.unwrap();
        with_app(|app| {
            if let Some(l) = app.rules.lists.get_mut(i as usize) {
                l.enabled = on;
            }
        });
        rules_changed(&ui, true);
        refresh_rules(&ui);
    });

    let w = ui.as_weak();
    ui.on_set_list_enabled(move |on| {
        let ui = w.unwrap();
        with_list(|l| l.enabled = on);
        editor_changed(&ui, true, false);
    });

    let w = ui.as_weak();
    ui.on_set_list_action(move |a| {
        let ui = w.unwrap();
        with_list(|l| {
            if !l.builtin {
                l.action = idx_to_action(a);
            }
        });
        editor_changed(&ui, true, false);
    });

    let w = ui.as_weak();
    ui.on_rename_list(move |name| {
        let ui = w.unwrap();
        let name = name.trim().to_string();
        let draft = with_app(|app| app.list_draft.is_some());
        if draft || !name.is_empty() {
            if with_list(|l| {
                if l.name == name { return false; }
                l.name = name;
                true
            }) == Some(true) {
                editor_changed(&ui, false, false);
            }
        }
    });

    let w = ui.as_weak();
    ui.on_delete_list(move || {
        let ui = w.unwrap();
        if with_app(|app| app.list_draft.is_some()) {
            ui.invoke_close_rule_editor();
            return;
        }
        let removed = with_app(|app| {
            let i = app.list_sel?;
            if app.rules.lists.get(i)?.builtin {
                return None; // базовые не удаляем
            }
            app.list_sel = None;
            Some(app.rules.lists.remove(i))
        });
        if let Some(l) = removed {
            rules_changed(&ui, l.enabled && !l.entries.is_empty());
            ui.set_rules_view(0);
            refresh_rules(&ui);
            show_toast(&ui, format!("Список «{}» удалён", l.name));
        }
    });

    let w = ui.as_weak();
    ui.on_add_entry(move |text| add_entries(&w.unwrap(), &text));

    let w = ui.as_weak();
    ui.on_toggle_zap_build(move || {
        ZAP_BUILD_OPEN.with(|c| c.set(!c.get()));
        refresh_rules(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_remove_entry(move |i| {
        let ui = w.unwrap();
        with_list(|l| {
            if (i as usize) < l.entries.len() {
                l.entries.remove(i as usize);
            }
        });
        editor_changed(&ui, true, false);
    });

    // Выбор программы из запущенных.
    let w = ui.as_weak();
    ui.on_pick_process(move || open_process_picker(&w.unwrap()));

    let w = ui.as_weak();
    ui.on_process_filter(move |f| {
        with_app(|app| app.process_filter = f.to_lowercase());
        refresh_processes(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_process_chosen(move |name| {
        let ui = w.unwrap();
        ui.set_picking(false);
        // Linux: у программ нет .exe — помечаем явно, иначе «python3.12» примется за домен.
        let name = if cfg!(windows) || name.to_ascii_lowercase().ends_with(".exe") {
            name.to_string()
        } else {
            format!("process:{name}")
        };
        if zap::take_pick_game() {
            zap::add_game(&ui, name);
            return;
        }
        add_entries(&ui, &name);
    });

    let w = ui.as_weak();
    ui.on_close_picker(move || {
        zap::take_pick_game();
        let ui = w.unwrap();
        ui.set_picking(false);
    });

    // Выбор готового набора.
    let w = ui.as_weak();
    ui.on_open_set_picker(move || {
        let ui = w.unwrap();
        with_app(|app| app.set_filter.clear());
        refresh_set_picker(&ui);
        ui.set_picking_set(true);
    });

    let w = ui.as_weak();
    ui.on_set_filter(move |f| {
        with_app(|app| app.set_filter = f.to_lowercase());
        refresh_set_picker(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_set_chosen(move |i| {
        let ui = w.unwrap();
        let Some(sv) = geo::CATALOG.get(i as usize) else { return };
        let added = with_list(|l| {
            let has_all = sv.entries.iter().all(|e| l.entries.iter().any(|x| x.eq_ignore_ascii_case(e)));
            if has_all {
                // повторное нажатие — убрать набор из списка
                l.entries.retain(|x| !sv.entries.iter().any(|e| x.eq_ignore_ascii_case(e)));
                false
            } else {
                // новый пустой список сразу называем по сервису
                if !l.builtin && l.entries.is_empty() && (l.name == NEW_LIST_NAME || l.name.is_empty()) {
                    l.name = sv.name.to_string();
                }
                for e in sv.entries {
                    if !l.entries.iter().any(|x| x.eq_ignore_ascii_case(e)) {
                        l.entries.push(e.to_string());
                    }
                }
                true
            }
        });
        if added.is_none() {
            return;
        }
        editor_changed(&ui, true, true);
        refresh_set_picker(&ui);
    });

    let w = ui.as_weak();
    ui.on_close_set_picker(move || w.unwrap().set_picking_set(false));
}

const NEW_LIST_NAME: &str = "Новый список";

/// Каталог наборов с заголовками групп; отмечены те, что уже есть в открытом списке.
fn refresh_set_picker(ui: &AppWindow) {
    let rows: Vec<SetRow> = with_app(|app| {
        let current: Vec<String> = editor_list(app)
            .map(|l| l.entries.iter().map(|e| e.to_ascii_lowercase()).collect())
            .unwrap_or_default();
        let f = app.set_filter.trim().to_string();
        let mut rows = Vec::new();
        let mut group = "";
        for (i, sv) in geo::CATALOG.iter().enumerate() {
            let hit = f.is_empty()
                || sv.name.to_lowercase().contains(&f)
                || sv.group.to_lowercase().contains(&f)
                || sv.entries.iter().any(|e| e.contains(&f));
            if !hit {
                continue;
            }
            if sv.group != group {
                group = sv.group;
                rows.push(SetRow { kind: 0, title: group.into(), sub: "".into(), added: false, index: -1 });
            }
            rows.push(SetRow {
                kind: 1,
                title: sv.name.into(),
                sub: sv.entries.join(" + ").into(),
                added: sv.entries.iter().all(|e| current.iter().any(|x| x == e)),
                index: i as i32,
            });
        }
        rows
    });
    ui.set_set_rows(ModelRc::new(VecModel::from(rows)));
}

fn add_entries(ui: &AppWindow, text: &str) {
    // «Через zapret»: домены, которые уже есть в сборке zapret, не дублируем.
    let build = with_app(|app| {
        let zap = editor_list(app).is_some_and(|l| l.action == Action::Zapret);
        if zap { zapret_build_domains(&app.store.dir) } else { Vec::new() }
    });
    let mut dup: Vec<String> = Vec::new();
    let changed = with_list(|l| {
        let mut changed = false;
        // Несколько записей — через пробел, запятую или с новой строки.
        // Путь с пробелами (C:\Program Files\...) — целиком.
        let parts: Vec<String> = if text.contains('\\') {
            vec![text.trim().to_string()]
        } else {
            text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').map(|s| s.trim().to_string()).collect()
        };
        for p in parts {
            if !build.is_empty() {
                let d = match parse_entry(&p) {
                    Ok(Entry::DomainSuffix(d)) => Some(d),
                    Ok(Entry::Domain(d)) => Some(format!("full:{d}")),
                    _ => None,
                };
                if let Some(d) = d.filter(|d| build.iter().any(|b| b.eq_ignore_ascii_case(d))) {
                    dup.push(d.trim_start_matches("full:").to_string());
                    continue;
                }
            }
            if !p.is_empty() && !l.entries.iter().any(|e| e.eq_ignore_ascii_case(&p)) {
                l.entries.push(p);
                changed = true;
            }
        }
        changed
    })
    .unwrap_or(false);
    if !dup.is_empty() {
        show_toast(ui, format!("{} уже есть в сборке zapret", dup.join(", ")));
    }
    if changed {
        editor_changed(ui, true, true);
    }
}

fn open_process_picker(ui: &AppWindow) {
    let generation = with_app(|app| {
        app.process_filter.clear();
        app.processes.clear();
        app.process_picker_generation += 1;
        app.process_picker_generation
    });
    refresh_processes(ui);
    ui.set_process_picker_loading(true);
    ui.set_picking(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let list = sys::running_processes();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_picking() || !with_app(|app| generation == app.process_picker_generation) {
                return;
            }
            with_app(|app| app.processes = list);
            ui.set_process_picker_loading(false);
            refresh_processes(&ui);
        });
    });
}

fn refresh_processes(ui: &AppWindow) {
    let items: Vec<SharedString> = with_app(|app| {
        app.processes.iter()
            .filter(|name| app.process_filter.is_empty() || name.to_lowercase().contains(&app.process_filter))
            .map(|name| name.as_str().into())
            .collect()
    });
    ui.set_processes(ModelRc::new(VecModel::from(items)));
}

// =====================================================================
// Настройки
// =====================================================================

fn refresh_settings(ui: &AppWindow) {
    with_app(|app| {
        ui.set_lan_bypass(app.settings.lan_bypass);
        ui.set_remote_direct(app.settings.remote_direct);
        ui.set_connect_on_start(app.settings.connect_on_start);
        ui.set_autostart(app.autostart);
        ui.set_close_action(app.settings.close_action);
        ui.set_dns_custom(app.settings.custom_dns);
        ui.set_dns_address(app.settings.dns_address.clone().into());
    });
    refresh_dns_note(ui);
}

/// Подпись под адресом своего DNS: куда пойдут запросы или что не так с адресом.
fn refresh_dns_note(ui: &AppWindow) {
    let (on, addr) = with_app(|app| (app.settings.custom_dns, app.settings.dns_address.clone()));
    let error = if on && !addr.trim().is_empty() {
        foxray::config::parse_dns(&addr).err()
    } else {
        None
    };
    ui.set_dns_note(error.map(|e| format!("{e}. Пока работает 1.1.1.1.")).unwrap_or_default().into());
}

/// Применить изменение DNS: переподключиться через 1.5 с, если подключены.
fn dns_changed(ui: &AppWindow) {
    refresh_dns_note(ui);
    let valid = with_app(|app| {
        let _ = app.store.save_settings(&app.settings);
        !app.settings.custom_dns
            || app.settings.dns_address.trim().is_empty()
            || foxray::config::parse_dns(&app.settings.dns_address).is_ok()
    });
    let weak = ui.as_weak();
    with_app(|app| {
        if valid && app.runner.is_some() {
            app.apply_timer.start(TimerMode::SingleShot, Duration::from_millis(1500), move || {
                if let Some(ui) = weak.upgrade() {
                    if with_app(|app| app.runner.is_some()) {
                        reconnect(&ui);
                    }
                }
            });
        } else {
            app.apply_timer.stop();
        }
    });
}

fn setup_settings(ui: &AppWindow) {
    let w = ui.as_weak();
    ui.on_lan_bypass_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.lan_bypass = on;
            let _ = app.store.save_settings(&app.settings);
        });
        ui.set_lan_bypass(on);
        if with_app(|app| app.runner.is_some()) {
            connect_impl(&ui, true);
        }
    });

    let w = ui.as_weak();
    ui.on_remote_direct_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.remote_direct = on;
            let _ = app.store.save_settings(&app.settings);
        });
        ui.set_remote_direct(on);
        if with_app(|app| app.runner.is_some()) {
            connect_impl(&ui, true);
        }
    });

    let w = ui.as_weak();
    ui.on_dns_custom_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| app.settings.custom_dns = on);
        ui.set_dns_custom(on);
        dns_changed(&ui);
    });

    let w = ui.as_weak();
    ui.on_dns_address_edited(move |text| {
        let ui = w.unwrap();
        let changed = with_app(|app| {
            let new = text.trim().to_string();
            let changed = app.settings.dns_address != new;
            app.settings.dns_address = new;
            changed
        });
        if changed {
            dns_changed(&ui);
        }
    });

    let w = ui.as_weak();
    ui.on_autostart_toggled(move |on| set_autostart(&w.unwrap(), on));

    let w = ui.as_weak();
    ui.on_connect_on_start_toggled(move |on| {
        with_app(|app| {
            app.settings.connect_on_start = on;
            let _ = app.store.save_settings(&app.settings);
        });
        w.unwrap().set_connect_on_start(on);
    });

    let w = ui.as_weak();
    ui.on_refresh_sub(move |i| {
        let ui = w.unwrap();
        let url = with_app(|app| app.settings.subscriptions.get(i as usize).map(|s| s.url.clone()));
        if let Some(u) = url {
            update_subs(&ui, Some(u));
        }
    });

    let w = ui.as_weak();
    ui.on_remove_sub(move |i| {
        let ui = w.unwrap();
        let url = with_app(|app| app.settings.subscriptions.get(i as usize).map(|s| s.url.clone()));
        if let Some(u) = url {
            remove_subscription(&ui, &u);
        }
    });

    ui.on_open_folder(|| {
        let dir = with_app(|app| app.store.dir.clone());
        open_path(&dir, false);
    });

    ui.on_open_rules_file(|| {
        let path = with_app(|app| {
            let p = app.store.rules_path();
            if !p.exists() {
                let _ = app.rules.save(&p.to_string_lossy());
            }
            p
        });
        open_path(&path, true);
    });

    let w = ui.as_weak();
    ui.on_open_log(move || {
        // Журнал пишут не только sing-box, но и подписки, zapret, обновление — показываем свежий.
        let ui = w.unwrap();
        refresh_log(&ui);
        ui.set_settings_view(1);
    });

    let w = ui.as_weak();
    ui.on_clear_log(move || {
        with_app(|app| app.log.clear());
        refresh_log(&w.unwrap());
    });
    let w = ui.as_weak();
    ui.on_log_filter_changed(move || refresh_log(&w.unwrap()));
    let w = ui.as_weak();
    ui.on_copy_log(move || {
        let ui = w.unwrap();
        let text = with_app(|app| {
            app.log.visible(ui.get_log_filter(), &ui.get_log_query(), ui.get_log_grouped())
                .into_iter().map(|entry| {
                    let mut line = format!("{} UTC [{}] {} — {}", entry.time, entry.kind.label(),
                        journal::group(entry), entry.title);
                    if !entry.endpoint.is_empty() { line += &format!(" · {}", entry.endpoint); }
                    if !entry.details.is_empty() { line += &format!("\n{}", entry.details); }
                    line
                }).collect::<Vec<_>>().join("\n")
        });
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text)) {
            Ok(()) => show_toast(&ui, "Записи скопированы"),
            Err(error) => show_toast(&ui, format!("Не удалось скопировать журнал: {error}")),
        }
    });
}

fn set_autostart(ui: &AppWindow, on: bool) {
    match sys::autostart::set(on) {
        Ok(()) => {
            with_app(|app| app.autostart = on);
            ui.set_autostart(on);
            ui.set_settings_message("".into());
        }
        Err(e) => {
            let actual = sys::autostart::is_enabled();
            with_app(|app| app.autostart = actual);
            ui.set_autostart(actual);
            ui.set_settings_message(format!("Автозапуск: {e}").into());
        }
    }
    refresh_tray();
}

fn open_path(path: &Path, edit: bool) {
    #[cfg(windows)]
    {
        let prog = if edit { "notepad" } else { "explorer" };
        let _ = std::process::Command::new(prog).arg(path).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = edit;
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

// =====================================================================
// Трей
// =====================================================================

fn tray_state() -> tray::TrayState {
    with_app(|app| tray::TrayState {
        conn_state: app.conn_state,
        servers: app.profiles.iter().map(|p| p.name.clone()).collect(),
        selected: app.settings.selected,
        autostart: app.autostart,
    })
}

fn refresh_tray() {
    let data = tray_state();
    with_app(|app| {
        if let Some(t) = &app.tray {
            t.update(&data);
        }
    });
}

fn show_window(ui: &AppWindow) {
    let _ = ui.show();
    if is_wayland(ui) {
        use slint::winit_030::WinitWindowAccessor;
        ui.window().with_winit_window(|window| window.focus_window());
    } else {
        ui.window().set_minimized(false);
        let _ = style_window(ui);
    }
    repaint_window(ui);
}

fn poll_tray(ui: &AppWindow) {
    use tray_icon::menu::MenuEvent;
    use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

    while let Ok(ev) = MenuEvent::receiver().try_recv() {
        let id = ev.id.as_ref().to_string();
        match id.as_str() {
            "open" => show_window(ui),
            "toggle" => toggle(ui),
            "autostart" => {
                let on = !with_app(|app| app.autostart);
                set_autostart(ui, on);
            }
            "quit" => {
                let _ = slint::quit_event_loop();
            }
            other => {
                if let Some(i) = other.strip_prefix("srv:").and_then(|s| s.parse::<usize>().ok()) {
                    select_server(ui, i);
                    // Выбор сервера из трея при выключенном VPN — сразу подключаемся.
                    if with_app(|app| app.runner.is_none()) {
                        connect(ui);
                    }
                }
            }
        }
    }
    while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
        match ev {
            TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
            | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } => show_window(ui),
            _ => {}
        }
    }
}

/// Удалить подписку вместе с её серверами (из настроек и со вкладки «Серверы»).
fn remove_subscription(ui: &AppWindow, url: &str) {
    let name = with_app(|app| {
        let i = app.settings.subscriptions.iter().position(|s| s.url == url)?;
        let sub = app.settings.subscriptions.remove(i);
        let key = selected_key(app);
        app.settings.favorites.retain(|f| f.sub != sub.url);
        app.profiles.retain(|p| p.sub.as_deref() != Some(sub.url.as_str()));
        app.sub_info.remove(&sub.url);
        reselect(app, key);
        save_all(app);
        Some(sub.name)
    });
    refresh_servers(ui);
    refresh_home(ui);
    refresh_subs(ui);
    refresh_tray();
    if let Some(n) = name {
        show_toast(ui, format!("Подписка {n} удалена"));
    }
}
