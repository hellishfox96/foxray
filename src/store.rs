//! Где лежат файлы приложения и как сохраняются серверы/настройки.

use crate::link::{parse_many, Profile};
use crate::subs::Subscription;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SINGBOX_EXE: &str = if cfg!(windows) { "sing-box.exe" } else { "sing-box" };

/// Папка приложения: где лежит sing-box. Ищем рядом с exe и на 3 уровня выше
/// (чтобы работало и из target\release при разработке). Если не нашли — папка exe.
pub fn app_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let mut dir = Some(exe_dir.as_path());
    for _ in 0..4 {
        match dir {
            Some(d) if d.join(SINGBOX_EXE).exists() => return d.to_path_buf(),
            Some(d) => dir = d.parent(),
            None => break,
        }
    }
    exe_dir
}

pub fn singbox_path(dir: &Path) -> Option<PathBuf> {
    let p = dir.join(SINGBOX_EXE);
    p.exists().then_some(p)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub statistics: StatisticsSettings,
    pub lan_bypass: bool,
    /// Удалённый рабочий стол (RDP) мимо VPN.
    pub remote_direct: bool,
    pub vpn_only_apps: Vec<String>,
    pub vpn_only_wfp: bool,
    pub selected: Option<usize>,
    /// Подключаться сразу при запуске программы.
    pub connect_on_start: bool,
    pub subscriptions: Vec<Subscription>,
    /// Подсказку «я в трее» уже показывали.
    pub tray_hint_shown: bool,
    /// Кнопка «Закрыть»: 0 — в трей, 1 — в панель задач, 2 — выход.
    pub close_action: i32,
    /// Свой DNS-сервер включён.
    pub custom_dns: bool,
    /// Адрес своего DNS (хранится и при выключенном переключателе).
    pub dns_address: String,
    /// Zapret включён (только Windows).
    pub zapret_enabled: bool,
    pub zapret_direct: bool,
    /// Стратегия zapret — имя .bat без расширения: «general (ALT3)».
    pub zapret_strategy: String,
    /// Требуется первый успешный подбор после установки сборки из Foxray.
    pub zapret_needs_strategy: bool,
    /// Результаты последней проверки стратегий: стратегия → «7/7 · 180 мс».
    pub zapret_results: std::collections::BTreeMap<String, String>,
    /// Включать zapret при запуске Foxray (если был включён при выходе). Выкл — после запуска zapret выключен.
    pub zapret_autostart: bool,
    /// Номер этого устройства для подписок с ограничением устройств (HWID). Создаётся сам.
    pub hwid: String,
    /// Избранные серверы (блок «Избранное» сверху на вкладке «Серверы»).
    pub favorites: Vec<Favorite>,
    /// Zapret → Игры: игровые порты (Game Filter) включены.
    pub zapret_games_on: bool,
    /// Игры мимо VPN через zapret: «preset:dbd» (готовая) или запись программы («Game.exe», «process:game»).
    pub zapret_games: Vec<String>,
}

/// Избранный сервер. Номер в списке не годится — подписка при обновлении заменяет серверы,
/// поэтому запоминаем, откуда он, имя и адрес: найдётся, если не поменялось хотя бы одно из двух.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Favorite {
    /// Ссылка подписки («» — свой сервер).
    pub sub: String,
    pub name: String,
    /// «адрес:порт»
    pub addr: String,
}

impl Favorite {
    pub fn of(p: &crate::link::Profile) -> Self {
        Self { sub: p.sub.clone().unwrap_or_default(), name: p.name.clone(), addr: format!("{}:{}", p.server, p.port) }
    }

    /// Это тот же сервер? Имя или адрес совпали (и источник тот же).
    pub fn matches(&self, p: &crate::link::Profile) -> bool {
        p.sub.as_deref().unwrap_or("") == self.sub && (p.name == self.name || format!("{}:{}", p.server, p.port) == self.addr)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StatisticsSettings {
    pub disabled: bool,
    pub apps: bool,
    pub ip: bool,
    pub no_ping: bool,
    pub erase_on_exit: bool,
    pub retention: usize,
    pub limit: usize,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self { statistics: StatisticsSettings::default(), lan_bypass: true, remote_direct: true, vpn_only_apps: Vec::new(), vpn_only_wfp: false, selected: None, connect_on_start: false, subscriptions: Vec::new(), tray_hint_shown: false, close_action: 0, custom_dns: false, dns_address: String::new(), zapret_enabled: false, zapret_direct: false, zapret_strategy: "general".into(), zapret_needs_strategy: false, zapret_results: Default::default(), zapret_autostart: true, hwid: String::new(), favorites: Vec::new(), zapret_games_on: false, zapret_games: Vec::new() }
    }
}

pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn rules_path(&self) -> PathBuf {
        self.path("rules.json")
    }

    pub fn config_path(&self) -> PathBuf {
        self.path("config.json")
    }

    /// Серверы из profiles.json. При первом запуске импортирует links.txt, если он есть.
    pub fn load_profiles(&self) -> Vec<Profile> {
        if let Ok(text) = std::fs::read_to_string(self.path("profiles.json")) {
            if let Ok(list) = serde_json::from_str(&text) {
                return list;
            }
        }
        if let Ok(text) = std::fs::read_to_string(self.path("links.txt")) {
            let (list, _) = parse_many(&text);
            if !list.is_empty() {
                let _ = self.save_profiles(&list);
            }
            return list;
        }
        Vec::new()
    }

    pub fn save_profiles(&self, list: &[Profile]) -> std::io::Result<()> {
        write_atomic(&self.path("profiles.json"), &serde_json::to_string_pretty(list).unwrap())
    }

    pub fn load_settings(&self) -> AppSettings {
        self.read_settings().unwrap_or_default()
    }

    pub fn read_settings(&self) -> Option<AppSettings> {
        std::fs::read_to_string(self.path("settings.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
    }

    pub fn save_settings(&self, s: &AppSettings) -> std::io::Result<()> {
        write_atomic(&self.path("settings.json"), &serde_json::to_string_pretty(s).unwrap())
    }
}

/// Запись через временный файл, чтобы не потерять данные при сбое.
pub(crate) fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::AppSettings;

    #[test]
    fn old_settings_load_without_the_restart_toggle() {
        let old = r#"{"connect_on_start":true,"protect_rule_restart":false,"vpn_only_wfp":true}"#;
        let settings: AppSettings = serde_json::from_str(old).unwrap();
        let saved = serde_json::to_string(&settings).unwrap();
        assert!(!saved.contains("protect_rule_restart"));
        assert!(settings.connect_on_start);
        assert!(settings.vpn_only_wfp);
    }
}
