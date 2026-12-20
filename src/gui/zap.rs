//! Zapret в окне: включение, выбор и подбор стратегии, скачивание сборки.

use super::*;
use foxray::zapret;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(windows)]
#[path = "zap_background.rs"]
mod background;

#[derive(Default)]
pub(super) struct ZapState {
    #[cfg(windows)]
    background: background::State,
    /// Запущенный нами winws.exe.
    pub(super) winws: Option<zapret::Winws>,
    /// Адреса VPN-сервера — zapret их не трогает.
    ips: Vec<IpAddr>,
    /// Идёт подбор стратегии (флаг отмены).
    cancel: Option<Arc<AtomicBool>>,
    /// Какая стратегия сейчас проверяется.
    testing_id: Option<String>,
    /// Подбор: какая по счёту стратегия проверяется и сколько всего, имя проверяемой.
    test_pos: (usize, usize),
    test_title: String,
    progress: String,
    status: String,
    status_bad: bool,
    /// Идёт скачивание.
    busy: bool,
    /// Последняя версия на GitHub (если уже узнали).
    latest: Option<String>,
    /// Linux: ждём пароль для помощника с правами root.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    asking: bool,
    /// Linux: пароль не ввели — сами больше не спрашиваем (до явного действия).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    refused: bool,
    /// Список «Через zapret», с которым zapret запущен (чтобы перезапускать только при изменении).
    user_sig: String,
    /// Отложенный перезапуск после правки списка: срабатывает только последний.
    user_gen: u64,
}

// ---------------------------------------------------------------- игры

/// Готовая игра: как она называется и какие у неё программы.
struct GamePreset {
    id: &'static str,
    title: &'static str,
    procs: &'static [&'static str],
}

#[cfg(windows)]
const GAME_PRESETS: &[GamePreset] = &[
    GamePreset {
        id: "dbd",
        title: "Dead by Daylight",
        procs: &["DeadByDaylight-Win64-Shipping.exe", "DeadByDaylight-EGS-Shipping.exe", "DeadByDaylight-WinGDK-Shipping.exe"],
    },
    GamePreset { id: "warframe", title: "Warframe", procs: &["Warframe.x64.exe"] },
    GamePreset { id: "roblox", title: "Roblox", procs: &["RobloxPlayerBeta.exe"] },
    GamePreset { id: "lol", title: "League of Legends", procs: &["League of Legends.exe", "LeagueClient.exe", "RiotClientServices.exe"] },
];

/// Linux: игры из Steam идут через Proton (Wine) — система видит не «Game.exe», а программу Wine.
#[cfg(not(windows))]
const GAME_PRESETS: &[GamePreset] = &[
    GamePreset {
        id: "proton",
        title: "Игры через Proton / Wine",
        procs: &["wine64-preloader", "wine-preloader", "wine64", "wine"],
    },
    GamePreset { id: "roblox", title: "Roblox (Sober)", procs: &["sober"] },
];

fn preset(id: &str) -> Option<&'static GamePreset> {
    GAME_PRESETS.iter().find(|p| p.id == id)
}

/// Запись игры → записи правил (программы).
fn game_entries(item: &str) -> Vec<String> {
    match item.strip_prefix("preset:").and_then(preset) {
        Some(p) => p.procs.iter().map(|x| format!("process:{x}")).collect(),
        None if item.starts_with("preset:") => Vec::new(),
        None => vec![item.to_string()],
    }
}

/// Название и подпись строки игры.
fn game_row(item: &str) -> (String, String) {
    match item.strip_prefix("preset:").and_then(preset) {
        Some(p) => (p.title.to_string(), p.procs.join(", ")),
        None => (item.strip_prefix("process:").unwrap_or(item).to_string(), "программа".to_string()),
    }
}

thread_local! {
    /// Выбор запущенной программы открыт со страницы «Игры» (а не из списка правил).
    static PICK_GAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Выбор программы был для «Игр»? (флаг сбрасывается)
pub(super) fn take_pick_game() -> bool {
    PICK_GAME.with(|c| c.replace(false))
}

/// Список игр поменялся — игры идут мимо VPN только при включённом zapret и игровых портах.
fn games_changed(ui: &AppWindow) {
    with_app(|app| {
        let _ = app.store.save_settings(&app.settings);
    });
    if routing_active() && with_app(|app| app.settings.zapret_games_on && app.runner.is_some()) {
        reconnect(ui);
    }
    refresh(ui);
}

/// Программы игр, которые сейчас идут через zapret (для меток в «Соединениях»).
pub(super) fn game_procs() -> Vec<String> {
    if !routing_active() || !with_app(|app| app.settings.zapret_games_on) {
        return Vec::new();
    }
    with_app(|app| app.settings.zapret_games.clone())
        .iter()
        .flat_map(|g| game_entries(g))
        .map(|e| e.strip_prefix("process:").unwrap_or(&e).to_string())
        .collect()
}

pub(super) fn add_game(ui: &AppWindow, item: String) {
    let added = with_app(|app| {
        if app.settings.zapret_games.contains(&item) {
            return false;
        }
        app.settings.zapret_games.push(item.clone());
        true
    });
    if !added {
        show_toast(ui, "Эта игра уже в списке");
        return;
    }
    games_changed(ui);
}

/// Linux: zapret работает через помощника с правами root (pkexec, пароль — раз за запуск Foxray).
/// true — помощник готов, можно запускать. false — спрашиваем пароль в фоне,
/// по готовности снова вызовем `then`.
fn root_ready(ui: &AppWindow, then: fn(&AppWindow)) -> bool {
    #[cfg(target_os = "linux")]
    {
        if foxray::nfq::helper_ready() {
            return true;
        }
        let skip = with_app(|app| {
            let skip = app.zap.asking || app.zap.refused;
            if !skip {
                app.zap.asking = true;
            }
            skip
        });
        if skip {
            if with_app(|app| app.zap.refused) {
                set_status("Нет прав root — выключи и снова включи zapret, чтобы ввести пароль.", true);
                refresh(ui);
            }
            return false;
        }
        set_status("Нужен пароль администратора: nfqws и правила nftables работают от root.", false);
        refresh(ui);
        let w = ui.as_weak();
        std::thread::spawn(move || {
            let res = foxray::nfq::helper_start();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = w.upgrade() else { return };
                with_app(|app| {
                    app.zap.asking = false;
                    app.zap.refused = res.is_err();
                });
                match res {
                    Ok(()) => {
                        set_status("", false);
                        then(&ui);
                    }
                    Err(e) => {
                        set_status(e, true);
                        refresh(&ui);
                    }
                }
            });
        });
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ui, then);
        true
    }
}

fn zdir() -> PathBuf {
    with_app(|app| zapret::dir(&app.store.dir))
}

/// Включённый список «Через zapret» (записи как в rules.json). Пусто — нет или выключен.
fn user_entries() -> Vec<String> {
    with_app(|app| {
        app.rules
            .lists
            .iter()
            .filter(|l| l.enabled && l.action == Action::Zapret)
            .flat_map(|l| l.entries.iter().cloned())
            .collect()
    })
}

/// Отпечаток списка «Через zapret»: записи и какие наборы уже скачаны.
fn user_sig() -> String {
    let entries = user_entries();
    let sets = with_app(|app| app.store.dir.join("rulesets"));
    entries
        .iter()
        .map(|e| match foxray::rules::parse_entry(e) {
            Ok(foxray::rules::Entry::Geosite(t) | foxray::rules::Entry::Geoip(t)) => {
                let m = std::fs::metadata(geo::set_path(&sets, &t)).and_then(|m| m.modified()).ok();
                format!("{e}@{m:?}")
            }
            _ => e.clone(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Записать list-foxray.txt и ipset-foxray.txt из списка «Через zapret».
fn write_user_files(dir: &Path) -> (PathBuf, PathBuf) {
    let entries = user_entries();
    let (sets, singbox) = with_app(|app| (app.store.dir.join("rulesets"), store::singbox_path(&app.store.dir)));
    let lists = zapret::user_lists(&entries, &sets, singbox.as_deref());
    let sig = user_sig();
    with_app(|app| app.zap.user_sig = sig);
    zapret::write_user_lists(dir, &lists)
}

/// Список «Через zapret» поменялся (правка, включение, скачался набор) — перезапустить zapret
/// через 1.5 с, если он работает. Вызывать при любом изменении правил.
pub(super) fn user_list_changed(ui: &AppWindow) {
    let running = with_app(|app| app.zap.winws.is_some() && app.zap.cancel.is_none());
    if !running || user_sig() == with_app(|app| app.zap.user_sig.clone()) {
        return;
    }
    let gen = with_app(|app| {
        app.zap.user_gen += 1;
        app.zap.user_gen
    });
    let w = ui.as_weak();
    slint::Timer::single_shot(Duration::from_millis(1500), move || {
        let Some(ui) = w.upgrade() else { return };
        if with_app(|app| app.zap.user_gen == gen && app.zap.winws.is_some()) && user_sig() != with_app(|app| app.zap.user_sig.clone()) {
            apply(&ui);
            if with_app(|app| app.zap.winws.is_some()) {
                show_toast(&ui, "Zapret перезапущен с новым списком");
            }
        }
    });
}

/// Zapret сейчас обходит блокировки (включён и скачан) — список «Через zapret» действует.
pub(super) fn routing_active() -> bool {
    zapret::supported() && with_app(|app| app.settings.zapret_enabled) && zapret::installed(&zdir())
}

fn set_status(text: impl Into<String>, bad: bool) {
    with_app(|app| {
        app.zap.status = text.into();
        app.zap.status_bad = bad;
    });
}

/// «7/7 · 180 мс» → (7, 7).
fn parse_score(s: &str) -> Option<(usize, usize)> {
    let head = s.split_whitespace().next()?;
    let (a, b) = head.split_once('/')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// Для сортировки: лучше — больше открылось, потом быстрее. «7/7 · 180 мс» → (7/7, 180).
fn score_rank(s: &str) -> (i64, i64) {
    let (ok, total) = parse_score(s).unwrap_or((0, 1));
    let ms: i64 = s.split('·').nth(1).and_then(|x| x.trim().split_whitespace().next()?.parse().ok()).unwrap_or(99_999);
    (-((ok * 1000 / total.max(1)) as i64), ms)
}

thread_local! {
    /// Раскрыт ли блок «Ещё N — не проверены».
    static MORE_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn score_state(s: &str) -> i32 {
    match parse_score(s) {
        Some((ok, total)) if ok == total && total > 0 => 1,
        Some((0, _)) => 3,
        Some(_) => 2,
        None if s.starts_with("ошибка") => 3,
        None => 0,
    }
}

pub(super) fn setup(ui: &AppWindow) {
    ui.set_zapret_supported(zapret::supported());
    if !zapret::supported() {
        return;
    }
    #[cfg(windows)]
    background::setup(ui);

    let installed = zapret::installed(&zdir());
    with_app(|app| {
        if app.settings.zapret_enabled
            && (!installed || app.settings.zapret_needs_strategy || !app.settings.zapret_autostart)
        {
            app.settings.zapret_enabled = false;
            let _ = app.store.save_settings(&app.settings);
        }
    });

    let w = ui.as_weak();
    ui.on_zapret_direct_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.zapret_direct = on;
            app.direct.failed = false;
            let _ = app.store.save_settings(&app.settings);
        });
        refresh(&ui);
        direct::sync(&ui);
    });
    let w = ui.as_weak();
    ui.on_zapret_autostart_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.zapret_autostart = on;
            let _ = app.store.save_settings(&app.settings);
        });
        refresh(&ui);
    });

    let w = ui.as_weak();
    ui.on_zapret_toggled(move |on| {
        let ui = w.unwrap();
        if ui.get_zapret_busy() || ui.get_zapret_testing() || ui.get_zapret_needs_strategy()
            || (on && !zapret::installed(&zdir()))
        {
            refresh(&ui);
            return;
        }
        with_app(|app| {
            app.settings.zapret_enabled = on;
            app.direct.failed = false;
            app.zap.refused = false; // явное действие — можно снова спросить пароль (Linux)
            let _ = app.store.save_settings(&app.settings);
        });
        apply(&ui);
        direct::sync(&ui);
        // Списки zapret идут «напрямую» только при включённом zapret — нужен новый конфиг.
        if with_app(|app| app.runner.is_some()) {
            reconnect(&ui);
        }
        refresh(&ui);
    });

    let w = ui.as_weak();
    ui.on_zapret_select(move |i| {
        let ui = w.unwrap();
        let Some(s) = zapret::strategies(&zdir()).into_iter().nth(i as usize) else { return };
        with_app(|app| {
            app.settings.zapret_strategy = s.id.clone();
            let _ = app.store.save_settings(&app.settings);
        });
        if with_app(|app| app.settings.zapret_enabled) {
            apply(&ui);
            show_toast(&ui, format!("Стратегия {}", s.title));
        }
        refresh(&ui);
    });

    let w = ui.as_weak();
    ui.on_zapret_download(move || download(&w.unwrap()));

    let w = ui.as_weak();
    ui.on_games_toggled(move |on| {
        let ui = w.unwrap();
        with_app(|app| {
            app.settings.zapret_games_on = on;
            let _ = app.store.save_settings(&app.settings);
        });
        // Новые порты — перезапуск zapret; игры мимо VPN — новый конфиг.
        if with_app(|app| app.settings.zapret_enabled) {
            apply(&ui);
        }
        if routing_active() && with_app(|app| app.runner.is_some()) {
            reconnect(&ui);
        }
        refresh(&ui);
    });

    let w = ui.as_weak();
    ui.on_games_pick_process(move || {
        let ui = w.unwrap();
        PICK_GAME.with(|c| c.set(true));
        ui.invoke_pick_process();
    });

    let w = ui.as_weak();
    ui.on_games_open_presets(move || {
        let ui = w.unwrap();
        let have = with_app(|app| app.settings.zapret_games.clone());
        let rows: Vec<EntryItem> = GAME_PRESETS
            .iter()
            .map(|p| {
                let added = have.iter().any(|g| g.strip_prefix("preset:") == Some(p.id));
                EntryItem {
                    text: p.title.into(),
                    kind: if added { "уже в списке".into() } else { p.procs.join(", ").into() },
                    icon: if added { 6 } else { 0 },
                    first: false,
                    last: false,
                }
            })
            .collect();
        ui.set_game_presets(ModelRc::new(VecModel::from(rows)));
        ui.set_picking_game(true);
    });

    let w = ui.as_weak();
    ui.on_games_preset_chosen(move |i| {
        let ui = w.unwrap();
        ui.set_picking_game(false);
        if let Some(p) = GAME_PRESETS.get(i as usize) {
            add_game(&ui, format!("preset:{}", p.id));
        }
    });

    let w = ui.as_weak();
    ui.on_games_remove(move |i| {
        let ui = w.unwrap();
        with_app(|app| {
            if (i as usize) < app.settings.zapret_games.len() {
                app.settings.zapret_games.remove(i as usize);
            }
        });
        games_changed(&ui);
    });

    let w = ui.as_weak();
    ui.on_zapret_toggle_more(move || {
        MORE_OPEN.with(|c| c.set(!c.get()));
        refresh(&w.unwrap());
    });

    let w = ui.as_weak();
    ui.on_zapret_test(move || {
        with_app(|app| app.zap.refused = false);
        start_test(&w.unwrap());
    });

    ui.on_zapret_cancel_test(move || {
        with_app(|app| {
            if let Some(c) = &app.zap.cancel {
                c.store(true, Ordering::SeqCst);
                app.zap.progress = "Останавливаю проверку…".into();
            }
        });
    });

    ui.on_zapret_open_folder(move || {
        let d = zdir();
        let _ = std::fs::create_dir_all(&d);
        open_path(&d, false);
    });

    // Есть ли обновление сборки — тихо, в фоне.
    if zapret::installed(&zdir()) {
        let w = ui.as_weak();
        std::thread::spawn(move || {
            if let Ok(v) = zapret::latest_version() {
                let _ = slint::invoke_from_event_loop(move || {
                    with_app(|app| app.zap.latest = Some(v));
                    if let Some(ui) = w.upgrade() {
                        refresh(&ui);
                    }
                });
            }
        });
    }
    refresh(ui);
}

/// Всё, что видно на странице zapret и в строке настроек.
pub(super) fn refresh(ui: &AppWindow) {
    if !zapret::supported() {
        return;
    }
    let dir = zdir();
    let installed = zapret::installed(&dir);
    let version = zapret::version(&dir);
    let list = zapret::strategies(&dir);
    with_app(|app| {
        let z = &app.zap;
        let running = z.winws.is_some();
        #[cfg(windows)]
        ui.set_zapret_suggestion(z.background.suggestion().into());
        let sel = &app.settings.zapret_strategy;
        let sel_title = zapret::title_of(sel);
        ui.set_zapret_direct(app.settings.zapret_direct);
        ui.set_zapret_enabled(app.settings.zapret_enabled);
        ui.set_zapret_autostart(app.settings.zapret_autostart);
        ui.set_zapret_installed(installed);
        ui.set_zapret_needs_strategy(installed && app.settings.zapret_needs_strategy);
        let update = matches!((&z.latest, &version), (Some(l), Some(v)) if l != v);
        ui.set_zapret_update(update);
        ui.set_zapret_info(
            match (installed, &version, &z.latest) {
                (false, _, _) => "не установлена — Foxray скачает её с GitHub".to_string(),
                (true, Some(v), Some(l)) if l != v => format!("версия {v}, есть новая {l}"),
                (true, Some(v), _) => match zapret::engine_version(&dir) {
                    Some(e) => format!("версия {v} · {} {e}", zapret::linux_engine_name(&dir)),
                    None => format!("версия {v}"),
                },
                (true, None, _) => "установлена".to_string(),
            }
            .into(),
        );
        ui.set_zapret_status(z.status.clone().into());
        ui.set_zapret_status_bad(z.status_bad);
        ui.set_zapret_busy(z.busy);
        ui.set_zapret_testing(z.cancel.is_some());
        ui.set_zapret_progress(z.progress.clone().into());
        ui.set_zapret_short(
            if z.busy {
                "установка сборки…".to_string()
            } else if z.cancel.is_some() {
                "подбираю стратегию…".to_string()
            } else if !installed {
                "не установлен".to_string()
            } else if app.settings.zapret_needs_strategy {
                "нужно подобрать стратегию".to_string()
            } else if !app.settings.zapret_enabled {
                "выключен".to_string()
            } else if running {
                format!("работает · {sel_title}")
            } else {
                "включён, но не запущен".to_string()
            }
            .into(),
        );
        // Сверху — проверяемая и проверенные (лучшие первыми), остальные свёрнуты в «Ещё N».
        let testing_any = z.cancel.is_some();
        let mut tested: Vec<(usize, ZapretRow, (i64, i64))> = Vec::new();
        let mut rest: Vec<(usize, ZapretRow)> = Vec::new();
        for (i, s) in list.iter().enumerate() {
            let testing = z.testing_id.as_deref() == Some(s.id.as_str());
            let result = app.settings.zapret_results.get(&s.id).cloned().unwrap_or_default();
            let row = ZapretRow {
                title: s.title.clone().into(),
                result: if testing {
                    "проверяю…".into()
                } else if result.is_empty() {
                    "".into()
                } else if score_state(&result) == 3 {
                    "не работает".into()
                } else {
                    result.clone().into()
                },
                selected: s.id == *sel,
                state: if testing { 4 } else { score_state(&result) },
                index: i as i32,
                ..Default::default()
            };
            if testing {
                tested.insert(0, (i, row, (i64::MIN, 0)));
            } else if !result.is_empty() {
                tested.push((i, row, score_rank(&result)));
            } else {
                rest.push((i, row));
            }
        }
        tested.sort_by_key(|t| t.2);
        let mut rows: Vec<ZapretRow> = tested.into_iter().map(|t| t.1).collect();
        // Ничего не проверено — выбранную показываем сверху.
        if rows.is_empty() {
            if let Some(p) = rest.iter().position(|r| r.1.selected) {
                rows.push(rest.remove(p).1);
            }
        }
        if !rest.is_empty() {
            let open = MORE_OPEN.with(|c| c.get());
            rows.push(ZapretRow {
                title: format!("Ещё {} — {}", rest.len(), if testing_any { "в очереди" } else { "не проверены" }).into(),
                header: true,
                selected: open, // у шапки — «раскрыто»
                ..Default::default()
            });
            if open {
                rows.extend(rest.into_iter().map(|r| r.1));
            }
        }
        if let Some(r) = rows.first_mut() {
            r.first = true;
        }
        if let Some(r) = rows.last_mut() {
            r.last = true;
        }
        ui.set_zapret_test_pos(z.test_pos.0 as i32);
        ui.set_zapret_test_total(z.test_pos.1 as i32);
        ui.set_zapret_test_title(z.test_title.clone().into());
        let user_n: usize = app.rules.lists.iter().filter(|l| l.action == Action::Zapret).map(|l| l.entries.len()).sum();
        ui.set_zapret_user_sub(
            if user_n == 0 { "«Через zapret» в правилах · пусто".to_string() } else { format!("«Через zapret» в правилах · {}", plural_n(user_n)) }.into(),
        );
        ui.set_zapret_rows(ModelRc::new(VecModel::from(rows)));
        let games = &app.settings.zapret_games;
        let n = games.len();
        ui.set_games_on(app.settings.zapret_games_on);
        ui.set_games_sub(
            match (app.settings.zapret_games_on, n) {
                (false, _) => "выключено".to_string(),
                (true, 0) => "включено · список игр пуст".to_string(),
                (true, n) => format!("включено · {} мимо VPN", plural_games(n)),
            }
            .into(),
        );
        let game_rows: Vec<EntryItem> = games
            .iter()
            .enumerate()
            .map(|(i, g)| {
                let (title, sub) = game_row(g);
                EntryItem { text: title.into(), kind: sub.into(), icon: 0, first: i == 0, last: i + 1 == n }
            })
            .collect();
        ui.set_game_rows(ModelRc::new(VecModel::from(game_rows)));

        // Плитка на главной.
        let (title, sub, bad) = if z.busy {
            ("Установка Zapret".to_string(), String::new(), false)
        } else if z.cancel.is_some() {
            let sub = if z.test_title.is_empty() { "Проверяю, что открывается без zapret…".to_string() } else { format!("Проверяю {}…", z.test_title) };
            ("Подбор стратегии".to_string(), sub, false)
        } else if !installed {
            let sub = if z.status_bad { z.status.clone() } else { "Discord и YouTube без VPN".into() };
            ("Не установлен".into(), sub, z.status_bad)
        } else if app.settings.zapret_needs_strategy {
            let sub = if z.status_bad { z.status.clone() } else { "Готов к подбору".into() };
            ("Установлен".into(), sub, z.status_bad)
        } else if !app.settings.zapret_enabled {
            ("Выключен".into(), "Discord и YouTube без VPN".into(), false)
        } else if running {
            ("Работает".into(), "Discord · YouTube".into(), false)
        } else {
            ("Не запущен".into(), if z.status.is_empty() { "подробности — на странице zapret".into() } else { z.status.clone() }, true)
        };
        ui.set_zapret_home_title(title.into());
        ui.set_zapret_home_sub(sub.into());
        ui.set_zapret_home_bad(bad);
        ui.set_zapret_home_strategy(
            if z.cancel.is_some() && z.test_pos.1 > 0 {
                format!("{}/{}", z.test_pos.0, z.test_pos.1).into()
            } else if z.cancel.is_some() {
                "…".into()
            } else {
                sel_title.into()
            },
        );
    });
    refresh_routes(ui);
    // Карточка «Через zapret» в правилах зависит от того, включён ли zapret.
    if ui.get_zapret_routing() != routing_active() {
        refresh_rules(ui);
    }
}

/// Строка zapret для «Куда идёт трафик»: (название, подпись, работает ли). None — zapret выключен.
pub(super) fn home_route() -> Option<(String, String, bool)> {
    if !zapret::supported() {
        return None;
    }
    with_app(|app| {
        if !app.settings.zapret_enabled {
            return None;
        }
        let running = app.zap.winws.is_some();
        let sub = if app.zap.cancel.is_some() {
            "подбираю стратегию…".to_string()
        } else if running {
            String::new()
        } else {
            "zapret не запущен".into()
        };
        // Свой список «Через zapret» — следом: «Discord, YouTube, rutracker.org и ещё 2».
        let mut names: Vec<String> = vec!["Discord".into(), "YouTube".into()];
        for l in app.rules.lists.iter().filter(|l| l.enabled && l.action == Action::Zapret) {
            names.extend(l.entries.iter().cloned());
        }
        let all = RuleList { name: String::new(), builtin: false, enabled: true, action: Action::Zapret, entries: names };
        Some((summarize(&[&all]), sub, running))
    })
}

/// Перезапустить winws по текущим настройкам (или остановить, если zapret выключен).
pub(super) fn apply(ui: &AppWindow) {
    if !zapret::supported() {
        return;
    }
    // Старый процесс — долой (Drop его убивает).
    let (enabled, busy) = with_app(|app| {
        #[cfg(windows)]
        app.zap.background.reset(&mut app.log);
        app.zap.winws = None;
        (
            app.settings.zapret_enabled && !app.settings.zapret_needs_strategy,
            app.zap.busy || app.zap.cancel.is_some(),
        )
    });
    if busy {
        return;
    }
    if !enabled {
        set_status("", false);
        refresh(ui);
        return;
    }
    let dir = zdir();
    if !zapret::installed(&dir) {
        refresh(ui);
        return;
    }
    let foreign = zapret::foreign_winws(&[]);
    if !foreign.is_empty() {
        set_status(
            if cfg!(windows) {
                "Уже запущен другой zapret (окно «zapret: …» или служба zapret). Закрой его — два сразу мешают друг другу."
            } else {
                "Уже запущен другой Zapret. Останови его — два экземпляра мешают друг другу."
            },
            true,
        );
        refresh(ui);
        return;
    }
    if !root_ready(ui, apply) {
        return;
    }
    match prepare_args(&dir) {
        Err(e) => set_status(e, true),
        Ok((id, args)) => {
            #[cfg(windows)]
            let mut scoped = match foxray::zapret_probe::scoped_args(&dir, &args, false) {
                Ok(scoped) => Some(scoped),
                Err(error) => {
                    with_app(|app| app.log.system(LogKind::Warning, "Zapret", format!("Фоновая проверка недоступна — {error}")));
                    None
                }
            };
            #[cfg(windows)]
            let launch_args = scoped.as_deref().unwrap_or(&args);
            #[cfg(not(windows))]
            let launch_args = &args;
            let w = ui.as_weak();
            let on_log = move |line| {
                let w = w.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    with_app(|app| push_log(app, format!("zapret: {line}")));
                    if let Some(ui) = w.upgrade() {
                        if ui.get_settings_view() == 1 {
                            refresh_log(&ui);
                        }
                    }
                });
            };
            let res = zapret::Winws::start(&dir, launch_args, on_log.clone());
            #[cfg(windows)]
            let res = match res {
                Err(error) if scoped.take().is_some() => {
                    with_app(|app| app.log.system(LogKind::Warning, "Zapret", format!("Изолированный фильтр не запустился — {error}")));
                    zapret::Winws::start(&dir, &args, on_log)
                }
                result => result,
            };
            match res {
                Ok(p) => {
                    with_app(|app| {
                        push_log(app, format!("foxray: zapret запущен, стратегия {}", zapret::title_of(&id)));
                        app.zap.winws = Some(p);
                        #[cfg(windows)]
                        if scoped.is_some() {
                            app.zap.background.started(id, args);
                        }
                    });
                    set_status("", false);
                }
                Err(e) => set_status(e, true),
            }
        }
    }
    refresh(ui);
}

/// Аргументы winws для выбранной стратегии (нет такой — первая по списку).
fn prepare_args(dir: &Path) -> Result<(String, Vec<String>), String> {
    zapret::ensure_user_lists(dir);
    let ips = with_app(|app| app.zap.ips.clone());
    let ex = zapret::write_exclude(dir, &ips);
    let (host, ipset) = write_user_files(dir);
    let games = with_app(|app| app.settings.zapret_games_on);
    let extra = zapret::Extra { exclude: Some(&ex), hostlist: Some(&host), ipset: Some(&ipset), games };
    let list = zapret::strategies(dir);
    let want = with_app(|app| app.settings.zapret_strategy.clone());
    let s = list.iter().find(|s| s.id == want).or(list.first()).ok_or("в папке zapret нет стратегий")?;
    let text = std::fs::read_to_string(&s.file).map_err(|e| format!("{}: {e}", s.id))?;
    let args = zapret::parse_bat(&text, dir, extra).map_err(|e| format!("{}: {e}", s.title))?;
    Ok((s.id.clone(), args))
}

/// Каждую секунду: не умер ли winws.
pub(super) fn tick(ui: &AppWindow) {
    let died = with_app(|app| {
        let code = app.zap.winws.as_mut().and_then(|w| w.exited());
        if code.is_some() {
            #[cfg(windows)]
            app.zap.background.reset(&mut app.log);
            app.zap.winws = None;
        }
        code
    });
    if let Some(code) = died {
        set_status(format!("zapret остановился (код {code}). Подробности — в журнале. Выбери стратегию ещё раз, чтобы перезапустить."), true);
        refresh(ui);
    }
    #[cfg(windows)]
    background::tick(ui);
}

/// Список «напрямую» для sing-box: домены из списков zapret и сам Discord (голос идёт по IP).
pub(super) fn routing_list() -> Option<RuleList> {
    if !zapret::supported() || !with_app(|app| app.settings.zapret_enabled) {
        return None;
    }
    let dir = zdir();
    if !zapret::installed(&dir) {
        return None;
    }
    let mut entries = zapret::domains(&dir);
    // Discord и сторонние клиенты (голос идёт по IP — ловим по программе).
    // Vencord внутри обычного Discord — это всё ещё Discord; Vesktop, Equibop, Legcord — свои программы.
    if cfg!(windows) {
        for p in ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "Vesktop.exe", "Equibop.exe", "Legcord.exe", "ArmCord.exe"] {
            entries.push(p.into());
        }
    } else {
        for p in ["Discord", "discord", "DiscordPTB", "DiscordCanary", "vesktop", "Vesktop", "equibop", "legcord", "armcord"] {
            entries.push(format!("process:{p}"));
        }
    }
    // Свой список «Через zapret»: то, что zapret умеет обходить (домены, адреса, наборы).
    for e in user_entries() {
        use foxray::rules::Entry;
        let ok = matches!(
            foxray::rules::parse_entry(&e),
            Ok(Entry::DomainSuffix(_) | Entry::Domain(_) | Entry::Cidr(_) | Entry::Geosite(_) | Entry::Geoip(_))
        );
        if ok && !entries.contains(&e) {
            entries.push(e);
        }
    }
    // Игры — мимо VPN, их подключения на игровых портах обрабатывает zapret.
    if with_app(|app| app.settings.zapret_games_on) {
        for g in with_app(|app| app.settings.zapret_games.clone()) {
            for e in game_entries(&g) {
                if !entries.contains(&e) {
                    entries.push(e);
                }
            }
        }
    }
    Some(RuleList { name: "zapret".into(), builtin: false, enabled: true, action: Action::Direct, entries })
}

/// Адреса VPN-сервера сменились (новый сервер) — перезапустить zapret с новым исключением.
pub(super) fn set_server_ips(ui: &AppWindow, mut ips: Vec<IpAddr>) {
    ips.sort();
    ips.dedup();
    let changed = with_app(|app| {
        if app.zap.ips == ips {
            return false;
        }
        app.zap.ips = ips;
        app.zap.winws.is_some()
    });
    if changed {
        apply(ui);
    }
}

pub(super) fn stop_all() {
    with_app(|app| {
        #[cfg(windows)]
        app.zap.background.reset(&mut app.log);
        if let Some(c) = &app.zap.cancel {
            c.store(true, Ordering::SeqCst);
        }
        app.zap.winws = None;
    });
}

// ---------------------------------------------------------------- скачивание

fn download(ui: &AppWindow) {
    if with_app(|app| app.zap.busy || app.zap.cancel.is_some()) {
        return;
    }
    let dir = zdir();
    let was_installed = zapret::installed(&dir);
    with_app(|app| {
        #[cfg(windows)]
        app.zap.background.reset(&mut app.log);
        if !was_installed {
            app.settings.zapret_enabled = false;
            app.settings.zapret_needs_strategy = true;
            app.settings.zapret_results.clear();
            let _ = app.store.save_settings(&app.settings);
        }
        app.zap.busy = true;
        app.zap.winws = None; // файлы winws заняты, пока он работает
    });
    set_status("", false);
    ui.set_zapret_install_stage("Проверяю версию…".into());
    ui.set_zapret_install_percent(-1);
    refresh(ui);
    let w = ui.as_weak();
    std::thread::spawn(move || {
        let local = was_installed.then(|| zapret::version(&dir)).flatten();
        let result = zapret::latest_version().and_then(|v| {
            if local.as_deref() == Some(v.as_str()) {
                Ok((v, false))
            } else {
                zapret::download(&dir, &v, |progress| {
                    let w = w.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(ui) = w.upgrade() else { return };
                        let (stage, percent) = match progress {
                            zapret::InstallProgress::Downloading(Some(n)) => (format!("Загрузка · {n}%"), i32::from(n)),
                            zapret::InstallProgress::Downloading(None) => ("Загрузка…".into(), -1),
                            zapret::InstallProgress::Installing => ("Установка…".into(), -1),
                        };
                        ui.set_zapret_install_stage(stage.into());
                        ui.set_zapret_install_percent(percent);
                    });
                }).map(|_| (v, true))
            }
        });
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = w.upgrade() else { return };
            with_app(|app| app.zap.busy = false);
            if with_app(|app| app.settings.zapret_enabled) {
                apply(&ui);
                if with_app(|app| app.runner.is_some()) {
                    reconnect(&ui); // списки доменов могли поменяться
                }
            }
            match result {
                Ok((v, fresh)) => {
                    with_app(|app| {
                        app.zap.latest = Some(v.clone());
                        if fresh {
                            push_log(app, format!("foxray: zapret {v} скачан"));
                        }
                    });
                    if !with_app(|app| app.zap.status_bad) {
                        set_status(if fresh { format!("Установлена версия {v}.") } else { format!("Уже последняя версия ({v}).") }, false);
                    }
                }
                Err(e) => set_status(format!("Не получилось: {e}"), true),
            }
            refresh(&ui);
        });
    });
}

// ---------------------------------------------------------------- подбор стратегии

fn start_test(ui: &AppWindow) {
    if with_app(|app| app.zap.cancel.is_some() || app.zap.busy || app.zap.asking) {
        return;
    }
    let dir = zdir();
    if !zapret::installed(&dir) {
        return;
    }
    // Чужой zapret исказит результаты.
    let ours = with_app(|app| {
        #[cfg(windows)]
        app.zap.background.reset(&mut app.log);
        app.zap.winws.as_ref().map(zapret::Winws::pid).into_iter().collect::<Vec<_>>()
    });
    if !zapret::foreign_winws(&ours).is_empty() {
        set_status(
            if cfg!(windows) {
                "Сначала закрой другой zapret (окно «zapret: …» или службу zapret)."
            } else {
                "Сначала останови другой экземпляр Zapret."
            },
            true,
        );
        refresh(ui);
        return;
    }
    if !root_ready(ui, start_test) {
        return;
    }
    let first_selection = with_app(|app| app.settings.zapret_needs_strategy);
    // При включённом VPN сайты zapret должны идти «напрямую» — значит, zapret включаем.
    let mut wait = Duration::from_millis(0);
    if !with_app(|app| app.settings.zapret_enabled) {
        with_app(|app| {
            app.settings.zapret_enabled = true;
            if !first_selection {
                let _ = app.store.save_settings(&app.settings);
            }
        });
        if with_app(|app| app.runner.is_some()) {
            reconnect(ui);
            wait = Duration::from_secs(3);
        }
    }

    // Аргументы всех стратегий готовим здесь; битые сразу помечаем.
    zapret::ensure_user_lists(&dir);
    let ex = zapret::write_exclude(&dir, &with_app(|app| app.zap.ips.clone()));
    let (host, ipset) = write_user_files(&dir);
    let games = with_app(|app| app.settings.zapret_games_on);
    let extra = zapret::Extra { exclude: Some(&ex), hostlist: Some(&host), ipset: Some(&ipset), games };
    let mut jobs = Vec::new();
    for s in zapret::strategies(&dir) {
        let parsed = std::fs::read_to_string(&s.file)
            .map_err(|e| e.to_string())
            .and_then(|t| zapret::parse_bat(&t, &dir, extra));
        match parsed {
            Ok(args) => jobs.push((s.id, s.title, args)),
            Err(e) => with_app(|app| {
                push_log(app, format!("zapret: {} — {e}", s.title));
                app.settings.zapret_results.insert(s.id, format!("ошибка: {e}"));
            }),
        }
    }

    let cancel = Arc::new(AtomicBool::new(false));
    with_app(|app| {
        app.zap.winws = None;
        app.zap.cancel = Some(cancel.clone());
        app.zap.progress = "Проверяю, что открывается без zapret…".into();
        app.zap.status.clear();
        app.zap.status_bad = false;
        push_log(app, format!("foxray: подбор стратегии zapret — {} шт.", jobs.len()));
    });
    refresh(ui);

    let w = ui.as_weak();
    std::thread::spawn(move || {
        std::thread::sleep(wait);
        let post = |f: Box<dyn FnOnce(&AppWindow) + Send>| {
            let w = w.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = w.upgrade() {
                    f(&ui);
                    refresh(&ui);
                }
            });
        };

        let base = zapret::check_all();
        let base_text = base.text();
        let n = jobs.len();
        let mut scores: Vec<(String, String, zapret::Score)> = Vec::new();
        for (k, (id, title, args)) in jobs.into_iter().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            {
                let (id, title) = (id.clone(), title.clone());
                post(Box::new(move |_| {
                    with_app(|app| {
                        app.zap.testing_id = Some(id);
                        app.zap.test_pos = (k + 1, n);
                        app.zap.progress = format!("Проверяю {title} ({}/{n})…", k + 1);
                        app.zap.test_title = title;
                    })
                }));
            }
            let result = match zapret::Winws::start(&dir, &args, |_| {}) {
                Ok(mut p) => {
                    std::thread::sleep(Duration::from_millis(1500)); // WinDivert включается не мгновенно
                    if let Some(code) = p.exited() {
                        Err(format!("Zapret завершился перед проверкой сайтов (код {code})"))
                    } else {
                        let score = zapret::check_all();
                        match p.exited() {
                            Some(code) => Err(format!("Zapret завершился во время проверки сайтов (код {code})")),
                            None => Ok(score),
                        }
                    }
                }
                Err(e) => Err(e),
            };
            let text = match &result {
                Ok(s) => s.text(),
                Err(e) => format!("ошибка: {e}"),
            };
            {
                let (id, text) = (id.clone(), text.clone());
                let launch_failed = result.is_err();
                let fails = result.as_ref().map(|s| s.failed.join("; ")).unwrap_or_default();
                post(Box::new(move |_| {
                    with_app(|app| {
                        if launch_failed {
                            push_log(app, format!("zapret: {} — {text}", zapret::title_of(&id)));
                        } else if !fails.is_empty() {
                            push_log(app, format!("foxray: zapret {} — {text}; не открылось: {fails}", zapret::title_of(&id)));
                        }
                        app.settings.zapret_results.insert(id, text);
                    })
                }));
            }
            if let Ok(s) = result {
                scores.push((id, title, s));
            }
        }
        let cancelled = cancel.load(Ordering::SeqCst);

        post(Box::new(move |ui| {
            // Лучшие: больше открылось, при равенстве — быстрее.
            scores.sort_by(|a, b| b.2.ok.cmp(&a.2.ok).then(a.2.avg_ms.cmp(&b.2.avg_ms)));
            let best: Vec<&(String, String, zapret::Score)> = scores.iter().filter(|s| s.2.ok > 0).take(3).collect();
            let retry = first_selection && (cancelled || best.is_empty());
            let launch_failed = scores.is_empty();
            let summary = if first_selection && cancelled {
                "Подбор стратегии остановлен.".into()
            } else if launch_failed && !cancelled {
                "Zapret не запустился ни с одной стратегией. Подробности в «Настройки → Журнал».".into()
            } else if best.is_empty() {
                format!("Ни одна стратегия не открыла сайты (без zapret: {base_text}). Попробуй обновить сборку zapret.")
            } else {
                let names: Vec<&str> = best.iter().map(|s| s.1.as_str()).collect();
                format!(
                    "{}Без zapret: {base_text}. Лучшие: {}. Выбрана {} — зайди в голосовой канал; не работает голос — выбери следующую.",
                    if cancelled { "Проверка остановлена. " } else { "" },
                    names.join(", "),
                    names[0]
                )
            };
            with_app(|app| {
                if retry {
                    app.settings.zapret_enabled = false;
                } else if let Some(b) = best.first() {
                    app.settings.zapret_strategy = b.0.clone();
                    app.settings.zapret_needs_strategy = false;
                }
                let _ = app.store.save_settings(&app.settings);
                app.zap.cancel = None;
                app.zap.testing_id = None;
                app.zap.test_pos = (0, 0);
                app.zap.test_title.clear();
                app.zap.progress = summary.clone();
            });
            if retry {
                set_status(
                    if cancelled {
                        summary
                    } else if launch_failed {
                        "Zapret не запустился".into()
                    } else {
                        "Рабочая стратегия не найдена".into()
                    },
                    !cancelled,
                );
                if with_app(|app| app.runner.is_some()) {
                    reconnect(ui);
                }
            } else {
                apply(ui);
            }
        }));
    });
}

/// «1 запись», «3 записи», «7 записей».
fn plural_n(n: usize) -> String {
    format!("{n} {}", plural(n, "запись", "записи", "записей"))
}

/// «1 игра», «2 игры», «5 игр».
fn plural_games(n: usize) -> String {
    let w = match (n % 10, n % 100) {
        (1, x) if x != 11 => "игра",
        (2..=4, x) if !(12..=14).contains(&x) => "игры",
        _ => "игр",
    };
    format!("{n} {w}")
}
