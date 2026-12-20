//! Журнал текущего сеанса и контекст сообщений sing-box.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

const RECORD_LIMIT: usize = 300;
const CONTEXT_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    System,
    Route,
    Warning,
    Error,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Система",
            Self::Route => "Трафик",
            Self::Warning => "Внимание",
            Self::Error => "Ошибка",
        }
    }
}

pub struct Record {
    pub id: u64,
    pub time: String,
    pub kind: Kind,
    pub title: String,
    pub source: String,
    pub app: String,
    pub endpoint: String,
    pub details: String,
}

#[derive(Default)]
struct Context {
    app: String,
    endpoint: String,
}

#[derive(Default)]
pub struct Journal {
    events: VecDeque<Record>,
    routes: VecDeque<Record>,
    contexts: HashMap<u32, Context>,
    context_order: VecDeque<u32>,
    seen_connections: HashSet<String>,
    next_id: u64,
    pub dirty: bool,
}

impl Journal {
    pub fn begin_run(&mut self) {
        self.contexts.clear();
        self.context_order.clear();
        self.seen_connections.clear();
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.routes.clear();
        self.dirty = true;
    }

    pub fn system(&mut self, kind: Kind, source: &str, message: String) {
        self.record(kind, source, &message, "", "", "");
    }

    pub fn system_with_details(&mut self, kind: Kind, source: &str, title: &str, details: &str) {
        self.record(kind, source, title, "", "", details);
    }

    pub fn singbox(&mut self, raw: &str) {
        let (kind, id, message) = singbox_line(raw);
        if let Some(id) = id {
            let process = message
                .strip_prefix("router: found process path: ")
                .map(|path| {
                    path.rsplit_once(", user: ")
                        .or_else(|| path.rsplit_once(", user id: "))
                        .map_or(path, |(path, _)| path)
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(path)
                })
                .or_else(|| message.strip_prefix("router: found package name: "));
            let endpoint = message.split_once(": ").and_then(|(tag, text)| {
                tag.starts_with("inbound/")
                    .then_some(text)
                    .and_then(|text| {
                        text.strip_prefix("inbound connection to ")
                            .or_else(|| text.strip_prefix("inbound packet connection to "))
                    })
            });
            if process.is_some() || endpoint.is_some() {
                let context = self.context(id);
                if let Some(app) = process {
                    context.app = app.to_string();
                }
                if let Some(endpoint) = endpoint {
                    context.endpoint = endpoint.to_string();
                }
                return;
            }
            if kind == Kind::System {
                return;
            }
            let (app, endpoint) = self
                .contexts
                .get(&id)
                .map(|context| (context.app.clone(), context.endpoint.clone()))
                .unwrap_or_default();
            let title = if kind == Kind::Error {
                error_title(message)
            } else {
                message
            };
            self.record(kind, "sing-box", title, &app, &endpoint, raw);
        } else if !message.starts_with("router: found ")
            && !message.starts_with("router: failed to search process:")
        {
            self.record(kind, "sing-box", message, "", "", raw);
        }
    }

    pub fn snapshot(
        &mut self,
        list: &[crate::runner::Conn],
        route_for: impl Fn(&crate::runner::Conn) -> String,
    ) {
        let previous = std::mem::take(&mut self.seen_connections);
        for conn in list {
            if conn.id.is_empty()
                || !self.seen_connections.insert(conn.id.clone())
                || previous.contains(&conn.id)
            {
                continue;
            }
            let endpoint = if conn.port == 0 {
                conn.host.clone()
            } else if conn.host.contains(':') {
                format!("[{}]:{}", conn.host, conn.port)
            } else {
                format!("{}:{}", conn.host, conn.port)
            };
            self.record(
                Kind::Route,
                "sing-box",
                &route_for(conn),
                &conn.process,
                &endpoint,
                "",
            );
        }
    }

    pub fn visible(&self, filter: i32, search: &str, grouped: bool) -> Vec<&Record> {
        let search = search.trim().to_lowercase();
        let mut records: Vec<_> = self
            .events
            .iter()
            .chain(&self.routes)
            .filter(|entry| {
                (match filter {
                    1 => entry.kind == Kind::Route,
                    2 => matches!(entry.kind, Kind::Warning | Kind::Error),
                    3 => entry.kind == Kind::System,
                    _ => true,
                }) && (search.is_empty()
                    || [
                        &entry.title,
                        &entry.source,
                        &entry.app,
                        &entry.endpoint,
                        &entry.details,
                    ]
                    .iter()
                    .any(|value| value.to_lowercase().contains(&search)))
            })
            .collect();
        records.sort_unstable_by(|a, b| {
            if grouped {
                group(a).cmp(group(b)).then_with(|| b.id.cmp(&a.id))
            } else {
                b.id.cmp(&a.id)
            }
        });
        records
    }

    fn context(&mut self, id: u32) -> &mut Context {
        if !self.contexts.contains_key(&id) {
            if self.context_order.len() == CONTEXT_LIMIT {
                if let Some(old) = self.context_order.pop_front() {
                    self.contexts.remove(&old);
                }
            }
            self.context_order.push_back(id);
        }
        self.contexts.entry(id).or_default()
    }

    fn record(
        &mut self,
        kind: Kind,
        source: &str,
        title: &str,
        app: &str,
        endpoint: &str,
        details: &str,
    ) {
        self.next_id += 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let time = format!(
            "{:02}:{:02}:{:02}",
            now / 3600 % 24,
            now / 60 % 60,
            now % 60
        );
        let queue = if kind == Kind::Route {
            &mut self.routes
        } else {
            &mut self.events
        };
        if queue.len() == RECORD_LIMIT {
            queue.pop_front();
        }
        queue.push_back(Record {
            id: self.next_id,
            time,
            kind,
            title: title.into(),
            source: source.into(),
            app: app.into(),
            endpoint: endpoint.into(),
            details: details.into(),
        });
        self.dirty = true;
    }
}

pub fn group(record: &Record) -> &str {
    if !record.app.is_empty() {
        &record.app
    } else if record.kind == Kind::System
        || (record.source != "sing-box" && record.endpoint.is_empty())
    {
        &record.source
    } else {
        "Программа не определена"
    }
}

fn singbox_line(raw: &str) -> (Kind, Option<u32>, &str) {
    for (offset, word) in raw.split_whitespace().take(4).scan(0, |end, word| {
        let start = *end + raw[*end..].find(word).unwrap_or_default();
        *end = start + word.len();
        Some((*end, word))
    }) {
        let kind = match word.split('[').next().unwrap_or(word) {
            "INFO" | "DEBUG" | "TRACE" => Kind::System,
            "WARN" => Kind::Warning,
            "ERROR" | "FATAL" | "PANIC" => Kind::Error,
            _ => continue,
        };
        let body = raw[offset..].trim_start();
        if let Some((context, message)) = body
            .strip_prefix('[')
            .and_then(|body| body.split_once("] "))
        {
            if let Some(id) = context
                .split_whitespace()
                .next()
                .and_then(|id| id.parse().ok())
            {
                return (kind, Some(id), message);
            }
        }
        return (kind, None, body);
    }
    (Kind::System, None, raw)
}

fn error_title(message: &str) -> &str {
    let lower = message.to_lowercase();
    if lower.contains("timeout")
        || lower.contains("deadline exceeded")
        || lower.contains("timed out")
    {
        "Истекло время ожидания"
    } else if lower.contains("refused") {
        "В соединении отказано"
    } else if message.starts_with("dns:") || lower.contains("no such host") {
        "Ошибка DNS"
    } else if lower.contains("network is unreachable") || lower.contains("no route to host") {
        "Нет маршрута до адреса"
    } else {
        "Ошибка соединения"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contextual_failure_contains_only_its_own_app_and_destination() {
        let mut journal = Journal::default();
        journal.singbox(
            "INFO[0001] [42 0ms] inbound/tun[tun-in]: inbound connection to example.org:443",
        );
        journal.singbox(r#"+0300 2026-11-27 10:11:00 INFO [42 1ms] router: found process path: C:\Program Files\Firefox\firefox.exe, user: test"#);
        journal.singbox("INFO[0001] [43 0ms] router: found process path: /usr/bin/discord");
        journal.singbox("ERROR[0002] [42 1s] connection: open connection: i/o timeout");
        let errors = journal.visible(2, "FIREFOX", false);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].endpoint, "example.org:443");
        assert_eq!(errors[0].title, "Истекло время ожидания");
        journal.begin_run();
        journal.singbox("ERROR[0001] [42 1ms] dns: lookup failed");
        assert_eq!(journal.visible(2, "", false)[0].app, "");
        assert_eq!(journal.visible(2, "", false)[0].title, "Ошибка DNS");
    }

    #[test]
    fn traffic_does_not_evict_errors_or_duplicate_an_active_snapshot() {
        let mut journal = Journal::default();
        journal.singbox("ERROR[0000] startup failed");
        for id in 0..=RECORD_LIMIT {
            let conn = crate::runner::Conn {
                id: id.to_string(),
                host: "::1".into(),
                port: 443,
                network: "tcp".into(),
                process: "test.exe".into(),
                outbound: "proxy".into(),
                rule: String::new(),
                up: 0,
                down: 0,
                age_secs: None,
            };
            journal.snapshot(std::slice::from_ref(&conn), |_| "VPN".into());
            journal.snapshot(&[conn], |_| panic!("duplicate connection"));
        }
        assert_eq!(journal.visible(1, "", false).len(), RECORD_LIMIT);
        assert_eq!(journal.visible(1, "", false)[0].endpoint, "[::1]:443");
        assert_eq!(journal.visible(2, "", false).len(), 1);
    }
}
