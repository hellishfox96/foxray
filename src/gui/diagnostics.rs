//! Управление экраном диагностики: работа в фоне, без изменения TUN.
use super::{with_app, refresh_home, refresh_servers, AppWindow, DiagnosticRow, ModelRc, VecModel};
use foxray::{diagnostics as diag, link::Profile, store};
use slint::{ComponentHandle, Timer};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::Duration;

struct Session {
    index: usize,
    profile: Profile,
    dns: Option<String>,
    token: Arc<AtomicBool>,
    rows: BTreeMap<usize, diag::Step>,
    outcome: diag::Outcome,
}
thread_local! {
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}
static ACTIVE: AtomicBool = AtomicBool::new(false);
pub(super) fn busy() -> bool { ACTIVE.load(Ordering::Acquire) }

fn same(token: &Arc<AtomicBool>) -> bool {
    SESSION.with(|s| s.borrow().as_ref().is_some_and(|s| Arc::ptr_eq(&s.token, token)))
}
fn render(ui: &AppWindow) {
    let rows = SESSION.with(|s| s.borrow().as_ref().map(|s| {
        s.rows.values().map(|r| DiagnosticRow {
            title: r.title.clone().into(),
            detail: r.detail.clone().into(),
            status: r.status,
        }).collect::<Vec<_>>()
    }).unwrap_or_default());
    ui.set_diagnostic_rows(ModelRc::new(VecModel::from(rows)));
}
fn cancel(ui: &AppWindow, close: bool) {
    SESSION.with(|s| {
        let mut s=s.borrow_mut();
        if let Some(session)=s.as_ref() { session.token.store(true, Ordering::Relaxed); }
        if close { *s=None; }
    });
    if close { ui.set_diagnostic_running(false); }
    else { ui.set_diagnostic_message("Остановка проверок…".into()); }
}

fn open(ui: &AppWindow, index: usize) {
    cancel(ui, true);
    let Some((profile,dns))=with_app(|app| {
        app.profiles.get(index).cloned().map(|p| (p,app.settings.custom_dns.then(|| app.settings.dns_address.clone())))
    }) else { return };
    ui.set_diagnostic_name(format!("{} · {}",profile.name,if foxray::xray::enabled(&profile) {"Xray"} else {"sing-box"}).into());
    ui.set_diagnostic_can_fingerprint(false);
    ui.set_diagnostic_can_dns(false);
    let token=Arc::new(AtomicBool::new(false));
    SESSION.with(|s| *s.borrow_mut()=Some(Session { index, profile, dns, token:token.clone(), rows:BTreeMap::new(), outcome:diag::Outcome::default() }));
    ui.set_servers_view(2);
    render(ui);
    maybe_start(ui, token);
}
fn maybe_start(ui: &AppWindow, token: Arc<AtomicBool>) {
    if !same(&token) || token.load(Ordering::Relaxed) { return; }
    let (active,pinging,singbox)=with_app(|app| (
        app.want_connected || app.runner.is_some() || app.restart_guard.is_some(),
        !app.pings_running.is_empty(),store::singbox_path(&app.store.dir)
    ));
    if active {
        ui.set_diagnostic_running(false);
        ui.set_diagnostic_message("Отключите VPN вручную перед независимой проверкой. Активное соединение не трогаем.".into());
        return;
    }
    if pinging || busy() {
        ui.set_diagnostic_running(true);
        ui.set_diagnostic_message("Ожидание завершения предыдущих сетевых проверок…".into());
        let weak=ui.as_weak();
        Timer::single_shot(Duration::from_millis(500), move || {
            if let Some(ui)=weak.upgrade() {
                if same(&token) && token.load(Ordering::Relaxed) {
                    ui.set_diagnostic_running(false);
                    ui.set_diagnostic_message("Проверка отменена.".into());
                } else { maybe_start(&ui,token); }
            }
        });
        return;
    }
    let Some(singbox)=singbox else {
        ui.set_diagnostic_running(false);
        ui.set_diagnostic_message("Ядро sing-box не найдено.".into());
        return;
    };
    if ACTIVE.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err() { return; }
    let (profile,dns)=SESSION.with(|s| {
        let s=s.borrow(); let s=s.as_ref().unwrap();
        (s.profile.clone(),s.dns.clone())
    });
    ui.set_diagnostic_running(true);
    ui.set_diagnostic_message("Проверяем профиль, не изменяя системные маршруты…".into());
    let weak=ui.as_weak();
    std::thread::spawn(move || {
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            diag::run(&singbox,&profile,dns.as_deref(),&token,|row| {
                let t=token.clone();
                let _=weak.upgrade_in_event_loop(move |ui| {
                    if same(&t) && !t.load(Ordering::Relaxed) {
                        SESSION.with(|s| {
                            if let Some(s)=s.borrow_mut().as_mut() { s.rows.insert(row.id,row); }
                        });
                        render(&ui);
                    }
                });
            })
        }));
        ACTIVE.store(false,Ordering::Release);
        let _=weak.upgrade_in_event_loop(move |ui| {
            if !same(&token) { return; }
            ui.set_diagnostic_running(false);
            if token.load(Ordering::Relaxed) {
                ui.set_diagnostic_message("Проверка отменена. Рабочие настройки не изменены.".into());
                return;
            }
            match result {
                Ok(outcome) => {
                    ui.set_diagnostic_message(outcome.message.clone().into());
                    ui.set_diagnostic_can_fingerprint(outcome.fingerprint.is_some());
                    ui.set_diagnostic_can_dns(outcome.default_dns);
                    SESSION.with(|s| { if let Some(s)=s.borrow_mut().as_mut() {s.outcome=outcome;} });
                }
                Err(_) => ui.set_diagnostic_message("Внутренняя ошибка диагностики. Настройки не изменены.".into()),
            }
        });
    });
}

fn apply_fingerprint(ui: &AppWindow) {
    let Some((index,old,fp))=SESSION.with(|s| s.borrow().as_ref().and_then(|s| {
        s.outcome.fingerprint.clone().map(|fp| (s.index,s.profile.clone(),fp))
    })) else {return};
    let result=with_app(|app| -> Result<Profile,String> {
        if app.want_connected || app.runner.is_some() || app.restart_guard.is_some() {return Err("Сначала отключите VPN".into())}
        if app.profiles.get(index)!=Some(&old) {return Err("Профиль изменился; откройте диагностику заново".into())}
        let mut profiles=app.profiles.clone();
        if !diag::set_fingerprint(&mut profiles[index],&fp) {return Err("Эта настройка неприменима".into())}
        app.store.save_profiles(&profiles).map_err(|_|"Не удалось сохранить профиль".to_string())?;
        let updated=profiles[index].clone();
        app.profiles=profiles;
        Ok(updated)
    });
    match result {
        Ok(new) => {
            SESSION.with(|s| {if let Some(s)=s.borrow_mut().as_mut() {s.profile=new;s.outcome.fingerprint=None;}});
            ui.set_diagnostic_can_fingerprint(false);
            ui.set_diagnostic_message(format!("Сохранён отпечаток {fp} только для этого профиля. Предыдущий: {}.",diag::fingerprint(&old).unwrap_or("—")).into());
            refresh_servers(ui); refresh_home(ui);
        }
        Err(e)=>ui.set_diagnostic_message(e.into()),
    }
}
fn apply_dns(ui: &AppWindow) {
    let expected=SESSION.with(|s| s.borrow().as_ref().and_then(|s| s.outcome.default_dns.then(|| s.dns.clone()).flatten()));
    let Some(expected)=expected else {return};
    let result=with_app(|app| -> Result<(),String> {
        if app.want_connected || app.runner.is_some() || app.restart_guard.is_some() {return Err("Сначала отключите VPN".into())}
        if !app.settings.custom_dns || app.settings.dns_address!=expected {return Err("Настройка DNS уже изменена".into())}
        let mut settings=app.settings.clone();
        settings.custom_dns=false;
        app.store.save_settings(&settings).map_err(|_|"Не удалось сохранить DNS".to_string())?;
        app.settings=settings;
        Ok(())
    });
    match result {
        Ok(())=>{
            ui.set_dns_custom(false);
            ui.set_diagnostic_can_dns(false);
            ui.set_diagnostic_message("Включён штатный DNS. Старый адрес сохранён для возврата настройки.".into());
            SESSION.with(|s| {if let Some(s)=s.borrow_mut().as_mut() {s.dns=None;s.outcome.default_dns=false;}});
        }
        Err(e)=>ui.set_diagnostic_message(e.into()),
    }
}

pub(super) fn setup(ui: &AppWindow) {
    let w=ui.as_weak();ui.on_open_diagnostics(move |i| {if i>=0 {open(&w.unwrap(),i as usize);}});
    let w=ui.as_weak();ui.on_repeat_diagnostics(move || {
        let index=SESSION.with(|s| s.borrow().as_ref().map(|s|s.index));
        if let Some(i)=index {open(&w.unwrap(),i);}
    });
    let w=ui.as_weak();ui.on_cancel_diagnostics(move || cancel(&w.unwrap(),false));
    let w=ui.as_weak();ui.on_close_diagnostics(move || cancel(&w.unwrap(),true));
    let w=ui.as_weak();ui.on_apply_diagnostic_fingerprint(move || apply_fingerprint(&w.unwrap()));
    let w=ui.as_weak();ui.on_apply_diagnostic_dns(move || apply_dns(&w.unwrap()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Platform, WindowAdapter, PlatformError};
    use slint::PhysicalSize;
    use std::{cell::Cell, rc::Rc};

    #[test]
    fn diagnostic_page_renders_and_actions_are_explicit() {
        struct Backend(Rc<MinimalSoftwareWindow>);
        impl Platform for Backend {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                Ok(self.0.clone())
            }
        }
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Backend(window.clone()))).unwrap();
        let ui = AppWindow::new().unwrap();
        let seen = Rc::new(Cell::new(-1));
        let flag = seen.clone();
        let weak = ui.as_weak();
        ui.on_open_diagnostics(move |index| {
            flag.set(index);
            weak.unwrap().set_servers_view(2);
        });
        let applied = Rc::new(Cell::new(false));
        let flag = applied.clone();
        ui.on_apply_diagnostic_fingerprint(move || flag.set(true));
        ui.set_tab(1);
        ui.set_diagnostic_name("Тестовый профиль".into());
        ui.set_diagnostic_message("Firefox прошёл контроль. Проверьте DNS.".into());
        ui.set_diagnostic_rows(ModelRc::new(VecModel::from(vec![
            DiagnosticRow { title: "TCP-порт".into(), detail: "Сервер доступен, 21 мс".into(), status: 1 },
            DiagnosticRow { title: "TLS-отпечаток".into(), detail: "Chrome: 1/3; Firefox: 3/3. Можно попробовать Firefox.".into(), status: 3 },
            DiagnosticRow { title: "Свой DNS".into(), detail: "Не отвечает на тестовый запрос. Используйте штатный DNS.".into(), status: 2 },
        ])));
        ui.set_diagnostic_can_fingerprint(true);
        ui.set_diagnostic_can_dns(true);
        ui.invoke_open_diagnostics(7);
        assert_eq!(seen.get(), 7);
        assert_eq!(ui.get_servers_view(), 2);
        assert!(!applied.get());
        ui.show().unwrap();
        window.set_size(PhysicalSize::new(380, 760));
        slint::platform::update_timers_and_animations();
        std::thread::sleep(Duration::from_millis(220));
        slint::platform::update_timers_and_animations();
        let rendered=Cell::new(false);
        window.draw_if_needed(|renderer| {
            let mut pixels=slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(380,760);
            renderer.render(pixels.make_mut_slice(),380);
            rendered.set(true);
            if let Ok(dir)=std::env::var("FOXRAY_TEST_SCREENSHOTS") {
                image::save_buffer(std::path::Path::new(&dir).join("diagnostics.png"),pixels.as_bytes(),380,760,image::ColorType::Rgb8).unwrap();
            }
        });
        assert!(rendered.get());
        ui.invoke_apply_diagnostic_fingerprint();
        assert!(applied.get());
    }
}
