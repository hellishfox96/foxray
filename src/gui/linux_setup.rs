use super::AppWindow;
use slint::ComponentHandle;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

fn desktop_entry(exe: &Path, icon: &Path) -> io::Result<String> {
    let path = |p: &Path| {
        p.to_str()
            .filter(|s| !s.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or(io::ErrorKind::InvalidInput)
    };
    let mut command = String::new();
    for ch in path(exe)?.chars() {
        match ch {
            '%' => command.push('%'),
            '\\' | '`' | '$' | '"' => command.push('\\'),
            _ => {}
        }
        command.push(ch);
    }
    let exec = command.replace('\\', "\\\\");
    let icon = path(icon)?.replace('\\', "\\\\");
    Ok(format!("[Desktop Entry]\nType=Application\nName=Foxray\nExec=\"{exec}\"\nIcon={icon}\nTerminal=false\nCategories=Network;\n"))
}

fn shortcut() -> io::Result<()> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or(io::ErrorKind::NotFound)?;
    let dir = base.join("applications");
    fs::create_dir_all(&dir)?;
    let exe = std::env::current_exe()?;
    let icon_dir = base.join("icons/hicolor/256x256/apps");
    fs::create_dir_all(&icon_dir)?;
    let icon = icon_dir.join("foxray.png");
    let mut image = tempfile::NamedTempFile::new_in(icon_dir)?;
    image.write_all(include_bytes!("../../ui/icon.png"))?;
    image.persist(&icon)?;
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    file.write_all(desktop_entry(&exe, &icon)?.as_bytes())?;
    file.persist(dir.join("foxray.desktop"))?;
    Ok(())
}

fn install_packages() -> Result<String, String> {
    let mut missing = Vec::new();
    for alternatives in [
        &["libgtk-3-0t64", "libgtk-3-0"][..],
        &["libxdo3"][..],
        &["libayatana-appindicator3-1"][..],
    ] {
        let installed = alternatives.iter().any(|name| {
            Command::new("/usr/bin/dpkg-query")
                .args(["-W", "-f=${db:Status-Status}", name])
                .output()
                .is_ok_and(|o| o.status.success() && o.stdout == b"installed")
        });
        if !installed {
            // APT resolves the GTK virtual package on systems with the t64 transition.
            missing.push(*alternatives.last().unwrap());
        }
    }
    if missing.is_empty() {
        return Ok("Все зависимости установлены".into());
    }
    if !Path::new("/usr/bin/apt-get").exists() {
        return Err("Для установки через настройки нужен APT (Ubuntu или Debian)".into());
    }
    let status = Command::new("/usr/bin/pkexec")
        .args(["/usr/bin/apt-get", "install", "-y"])
        .args(missing)
        .status()
        .map_err(|e| format!("Не удалось запустить установку: {e}"))?;
    if status.success() {
        Ok("Зависимости установлены".into())
    } else {
        Err(format!("Установка не завершена ({status})"))
    }
}

pub(super) fn setup(ui: &AppWindow) {
    ui.set_linux_integration(true);
    let weak = ui.as_weak();
    ui.on_install_shortcut(move || {
        let note = shortcut()
            .map(|_| "Ярлык Foxray добавлен".to_string())
            .unwrap_or_else(|e| format!("Не удалось добавить ярлык: {e}"));
        weak.unwrap().set_integration_note(note.into());
    });
    let weak = ui.as_weak();
    ui.on_install_packages(move || {
        let ui = weak.unwrap();
        if ui.get_packages_busy() {
            return;
        }
        ui.set_packages_busy(true);
        ui.set_integration_note("Проверка зависимостей…".into());
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let note = install_packages().unwrap_or_else(|e| e);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_packages_busy(false);
                ui.set_integration_note(note.into());
            });
        });
    });
}
