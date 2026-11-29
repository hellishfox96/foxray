use super::*;

#[derive(Default)]
pub(super) struct State {
    #[cfg(windows)]
    firewall: Option<foxray::app_firewall::AppFirewall>,
    #[cfg(target_os = "linux")]
    file_dialog: Option<std::process::Child>,
    #[cfg(target_os = "linux")]
    file_dialog_timer: Timer,
    status: String,
}

pub(super) fn setup(ui: &AppWindow) {
    ui.set_vpn_apps_windows(cfg!(windows));
    ui.set_vpn_apps_file_picker(cfg!(any(windows, target_os = "linux")));
    #[cfg(windows)]
    {
        let (paths, enabled) = values();
        let current = update_firewall(&paths, enabled);
        let legacy = foxray::app_firewall::remove_legacy_filters();
        if let Err(message) = legacy
            .map_err(|error| format!("Не удалось снять старые фильтры Foxray: {error}"))
            .and_then(|()| current.map_err(|error| format!("Ошибка фильтров Windows: {error}")))
        {
            ui.set_settings_message(message.clone().into());
            show_toast(ui, message.clone());
            report(ui, message);
        }
    }
    refresh(ui);

    let weak = ui.as_weak();
    ui.on_vpn_app_add(move |path| {
        add_application(&weak.unwrap(), &path);
    });

    #[cfg(any(windows, target_os = "linux"))]
    {
        let weak = ui.as_weak();
        ui.on_vpn_app_browse(move || {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_picking() || !ui.get_process_picker_paths() {
                return;
            }
            #[cfg(windows)]
            finish_browse(&ui, choose_executable(&ui));
            #[cfg(target_os = "linux")]
            if let Err(error) = start_browse(&ui) {
                finish_browse(&ui, Err(error));
            }
        });
    }

    let weak = ui.as_weak();
    ui.on_vpn_app_remove(move |index| {
        let (mut apps, enabled) = values();
        if let Ok(index) = usize::try_from(index) {
            if index < apps.len() {
                apps.remove(index);
                save(&weak.unwrap(), apps, enabled);
            }
        }
    });

    let weak = ui.as_weak();
    ui.on_vpn_apps_filter_toggled(move |enabled| {
        if cfg!(windows) {
            let (apps, _) = values();
            save(&weak.unwrap(), apps, enabled);
        }
    });
}

#[cfg(any(windows, target_os = "linux"))]
fn finish_browse(ui: &AppWindow, result: Result<Option<String>, String>) {
    match result {
        Ok(Some(path)) => {
            ui.set_picking(false);
            add_application(ui, &path);
        }
        Ok(None) => {}
        Err(error) => {
            let message = format!("Не удалось открыть выбор программы: {error}");
            report(ui, message.clone());
            show_toast(ui, message);
        }
    }
}

#[cfg(target_os = "linux")]
fn start_browse(ui: &AppWindow) -> Result<(), String> {
    use std::process::{Command, Stdio};

    if with_app(|app| app.vpn_apps.file_dialog.is_some()) {
        return Ok(());
    }
    let child = Command::new(sys::self_exe().map_err(|e| e.to_string())?)
        .arg("--pick-app-file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| e.to_string())?;

    ui.set_vpn_app_browse_pending(true);
    let weak = ui.as_weak();
    with_app(|app| {
        app.vpn_apps.file_dialog = Some(child);
        app.vpn_apps.file_dialog_timer.start(
            TimerMode::Repeated,
            Duration::from_millis(100),
            move || {
                let Some(ui) = weak.upgrade() else { return };
                let status = with_app(|app| {
                    app.vpn_apps
                        .file_dialog
                        .as_mut()
                        .map(|child| child.try_wait())
                });
                match status {
                    Some(Ok(Some(_))) => {
                        let child = take_file_dialog().expect("завершившийся процесс выбора файла");
                        ui.set_vpn_app_browse_pending(false);
                        let result = child
                            .wait_with_output()
                            .map_err(|error| error.to_string())
                            .and_then(|output| {
                                if !output.status.success() {
                                    return Err(
                                        "диалог GTK недоступен. Можно указать путь вручную".into(),
                                    );
                                }
                                if output.stdout.is_empty() {
                                    return Ok(None);
                                }
                                String::from_utf8(output.stdout)
                                    .map(Some)
                                    .map_err(|_| "путь должен быть в UTF-8".into())
                            });
                        finish_browse(&ui, result);
                    }
                    Some(Err(error)) => {
                        cancel_browse(&ui);
                        finish_browse(&ui, Err(error.to_string()));
                    }
                    _ => {}
                }
            },
        );
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn take_file_dialog() -> Option<std::process::Child> {
    with_app(|app| {
        app.vpn_apps.file_dialog_timer.stop();
        app.vpn_apps.file_dialog.take()
    })
}

#[cfg(target_os = "linux")]
fn stop_file_dialog() {
    if let Some(mut child) = take_file_dialog() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub(super) fn cancel_browse(_ui: &AppWindow) {
    #[cfg(target_os = "linux")]
    {
        stop_file_dialog();
        _ui.set_vpn_app_browse_pending(false);
    }
}

#[cfg(target_os = "linux")]
pub(super) fn file_dialog_main() -> i32 {
    use gtk::prelude::*;
    use std::io::{Read, Write};

    // This process has its own GTK event loop, independent of Slint and the tray.
    // The pipe also closes if Foxray crashes while the dialog is open.
    std::thread::spawn(|| {
        let _ = std::io::stdin().read(&mut [0]);
        std::process::exit(0);
    });
    if let Err(error) = gtk::init() {
        eprintln!("GTK: {error}");
        return 1;
    }
    let dialog = gtk::FileChooserNative::new(
        Some("Выбрать программу"),
        None::<&gtk::Window>,
        gtk::FileChooserAction::Open,
        Some("Выбрать"),
        Some("Отмена"),
    );
    dialog.set_modal(true);
    if dialog.run() == gtk::ResponseType::Accept {
        let Some(path) = dialog.filename() else {
            return 1;
        };
        if std::io::stdout()
            .write_all(path.as_os_str().as_encoded_bytes())
            .is_err()
        {
            return 1;
        }
    }
    0
}

#[cfg(windows)]
fn choose_executable(ui: &AppWindow) -> Result<Option<String>, String> {
    use windows::core::w;
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{
        Common::COMDLG_FILTERSPEC, FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, SIGDN_FILESYSPATH,
    };

    struct ComApartment;
    impl Drop for ComApartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    let owner = native_hwnd(ui).ok_or("не найдено окно Foxray")?;
    let selected = (|| -> windows::core::Result<Option<String>> {
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
            let _apartment = ComApartment;
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetTitle(w!("Выбрать программу"))?;
            dialog.SetOptions(
                dialog.GetOptions()? | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR,
            )?;
            dialog.SetFileTypes(&[COMDLG_FILTERSPEC {
                pszName: w!("Программы Windows (*.exe)"),
                pszSpec: w!("*.exe"),
            }])?;
            match dialog.Show(HWND(owner as _)) {
                Err(error) if error.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
                result => result?,
            }
            let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
            let result = path.to_string();
            CoTaskMemFree(Some(path.0.cast()));
            Ok(Some(result?))
        }
    })();
    selected.map_err(|error| error.to_string())
}

pub(super) fn add_application(ui: &AppWindow, path: &str) {
    let path = match executable_path(path) {
        Ok(path) => path,
        Err(error) => return report(ui, error),
    };
    let (mut apps, enabled) = values();
    if apps.iter().any(|existing| same_path(existing, &path)) {
        return report(ui, "Программа уже в списке".into());
    }
    apps.push(path);
    if save(ui, apps, enabled) {
        ui.set_vpn_app_input("".into());
        ui.set_vpn_app_manual(false);
    }
}

pub(super) fn running_choices() -> Vec<(String, String)> {
    let mut seen_raw = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut choices: Vec<_> = sys::running_executables()
        .into_iter()
        .filter(|path| seen_raw.insert(path.clone()))
        .filter_map(|path| {
            let path = executable_path(path.to_str()?).ok()?;
            let key = if cfg!(windows) {
                path.to_ascii_lowercase()
            } else {
                path.clone()
            };
            if !seen_paths.insert(key) {
                return None;
            }
            let name = Path::new(&path).file_name()?.to_str()?.to_owned();
            Some((name, path))
        })
        .collect();
    choices.sort_by_cached_key(|(name, path)| (name.to_lowercase(), path.to_lowercase()));
    choices
}

fn values() -> (Vec<String>, bool) {
    with_app(|app| {
        (
            app.settings.vpn_only_apps.clone(),
            app.settings.vpn_only_wfp,
        )
    })
}

fn refresh(ui: &AppWindow) {
    let (apps, enabled) = values();
    #[cfg(windows)]
    let filter_summary = match (
        enabled,
        with_app(|app| app.vpn_apps.firewall.is_some()),
        apps.is_empty(),
    ) {
        (false, _, _) => "Системный фильтр выключен",
        (true, false, _) => "Фильтр Windows не подтверждён",
        (true, true, true) => "Фильтр включён · список пуст",
        (true, true, false) => "Действует, пока Foxray запущен",
    };
    #[cfg(not(windows))]
    let filter_summary = "Только маршрутизация";
    ui.set_vpn_apps_summary(filter_summary.into());
    ui.set_vpn_app_paths(ModelRc::new(VecModel::from(
        apps.into_iter().map(SharedString::from).collect::<Vec<_>>(),
    )));
    ui.set_vpn_apps_filter(enabled);
    ui.set_vpn_apps_status(with_app(|app| app.vpn_apps.status.clone()).into());
}

fn report(ui: &AppWindow, error: String) {
    with_app(|app| {
        app.vpn_apps.status = error.clone();
        app.log.system(LogKind::Error, "Защита приложений", error);
    });
    refresh(ui);
}

fn save(ui: &AppWindow, apps: Vec<String>, enabled: bool) -> bool {
    let (previous, was_enabled) = values();
    #[cfg(windows)]
    if let Err(error) = update_firewall(&apps, enabled) {
        report(ui, format!("Не удалось изменить фильтры Windows: {error}"));
        return false;
    }

    let result = with_app(|app| {
        app.settings.vpn_only_apps = apps;
        app.settings.vpn_only_wfp = enabled;
        if let Err(error) = app.store.save_settings(&app.settings) {
            app.settings.vpn_only_apps.clone_from(&previous);
            app.settings.vpn_only_wfp = was_enabled;
            return Err(error);
        }
        Ok(())
    });
    if let Err(error) = result {
        let message = format!("Не удалось сохранить список: {error}");
        #[cfg(windows)]
        {
            if let Err(rollback) = update_firewall(&previous, was_enabled) {
                report(
                    ui,
                    format!("{message}. Не удалось восстановить фильтры: {rollback}"),
                );
                return false;
            }
            if with_app(|app| app.conn_state == 2) {
                tunnel_started(ui);
            }
        }
        report(ui, message);
        return false;
    }

    with_app(|app| {
        app.vpn_apps.status.clear();
        app.log.system(
            LogKind::System,
            "Защита приложений",
            "Список приложений обновлён".into(),
        );
    });
    refresh(ui);
    if with_app(|app| app.runner.is_some() || app.restart_guard.is_some()) {
        connect_impl(ui, true);
        if with_app(|app| app.conn_state == 2) {
            tunnel_started(ui);
        }
    }
    true
}

pub(super) fn needs_tunnel_confirmation() -> bool {
    cfg!(windows)
        && with_app(|app| app.settings.vpn_only_wfp && !app.settings.vpn_only_apps.is_empty())
}

#[cfg(windows)]
fn update_firewall(apps: &[String], enabled: bool) -> Result<(), String> {
    with_app(|app| {
        let firewall = &mut app.vpn_apps.firewall;
        if !enabled {
            *firewall = None;
        } else if let Some(firewall) = firewall {
            firewall.replace(apps)?;
        } else {
            *firewall = Some(foxray::app_firewall::AppFirewall::start(apps)?);
        }
        Ok(())
    })
}

pub(super) fn tunnel_started(_ui: &AppWindow) {
    #[cfg(windows)]
    {
        let result = with_app(|app| {
            if let Some(firewall) = &mut app.vpn_apps.firewall {
                firewall
                    .allow_tunnel(&app.settings.vpn_only_apps, &Settings::default().tun_name)?;
            }
            Ok::<(), String>(())
        });
        if let Err(error) = result {
            report(
                _ui,
                format!("Не удалось разрешить приложениям доступ через TUN: {error}"),
            );
        }
    }
}

pub(super) fn tunnel_stopped(_ui: &AppWindow) {
    #[cfg(windows)]
    {
        let result = with_app(|app| {
            app.vpn_apps
                .firewall
                .as_mut()
                .map(|f| f.block_outside_vpn())
                .transpose()
        });
        if let Err(error) = result {
            report(_ui, format!("Не удалось снять разрешение туннеля: {error}"));
        }
    }
}

pub(super) fn shutdown() {
    #[cfg(windows)]
    with_app(|app| app.vpn_apps.firewall = None);
    #[cfg(target_os = "linux")]
    stop_file_dialog();
}

fn same_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn executable_path(input: &str) -> Result<String, String> {
    let path = Path::new(input.trim().trim_matches('"'));
    if !path.is_absolute() {
        return Err("Укажи полный путь к исполняемому файлу".into());
    }
    let path = path
        .canonicalize()
        .map_err(|e| format!("Не удалось открыть файл: {e}"))?;
    if !path.is_file() {
        return Err("Укажи исполняемый файл приложения".into());
    }
    let path = path.to_str().ok_or("Путь должен быть в UTF-8")?;
    #[cfg(windows)]
    {
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        if !path
            .as_bytes()
            .get(1..3)
            .is_some_and(|drive| drive == b":\\")
            || !path.to_ascii_lowercase().ends_with(".exe")
        {
            return Err("Укажи локальный файл .exe".into());
        }
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let lower = path.to_ascii_lowercase();
        if lower.starts_with(&format!(
            "{}\\",
            windows.to_ascii_lowercase().trim_end_matches('\\')
        )) || Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                ["foxray.exe", "foxray-gui.exe", "sing-box.exe"]
                    .iter()
                    .any(|own| name.eq_ignore_ascii_case(own))
            })
        {
            return Err("Системные файлы и исполняемые файлы Foxray нельзя добавлять".into());
        }
        return Ok(path.into());
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata =
                std::fs::metadata(path).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err("У файла нет разрешения на выполнение".into());
            }
        }
        Ok(path.into())
    }
}
