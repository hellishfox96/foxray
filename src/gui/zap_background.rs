//! Background strategy comparison for Windows.

use super::*;
use foxray::zapret_probe::{self, Probes};
use std::sync::Mutex;

const INTERVAL: Duration = Duration::from_secs(15 * 60);
const CANDIDATES_PER_RUN: usize = 4;

#[derive(Default)]
pub(super) struct State {
    current: Option<(String, Vec<String>)>,
    next: Option<Instant>,
    job: Option<Arc<Job>>,
    suggestion: Option<(String, String)>,
    cursor: usize,
}

#[derive(Default)]
struct Job {
    cancelled: AtomicBool,
    child: Mutex<Option<zapret::Winws>>,
}

impl State {
    pub(super) fn reset(&mut self, log: &mut Journal) {
        if let Some(job) = self.job.take() {
            log.system(
                LogKind::System,
                "Zapret",
                "Фоновая проверка отменена".into(),
            );
            job.cancelled.store(true, Ordering::Relaxed);
            job.child.lock().unwrap().take();
        }
        self.current = None;
        self.next = None;
        self.suggestion = None;
        self.cursor = 0;
    }

    pub(super) fn started(&mut self, id: String, args: Vec<String>) {
        self.current = Some((id, args));
        self.next = Some(Instant::now() + INTERVAL);
    }

    pub(super) fn suggestion(&self) -> &str {
        self.suggestion.as_ref().map_or("", |(_, detail)| detail)
    }
}

pub(super) fn setup(ui: &AppWindow) {
    let weak = ui.as_weak();
    ui.on_zapret_accept_suggestion(move || {
        let ui = weak.unwrap();
        let Some((old, id)) = with_app(|app| {
            let (id, _) = app.zap.background.suggestion.take()?;
            let old = std::mem::replace(&mut app.settings.zapret_strategy, id.clone());
            Some((old, id))
        }) else {
            return;
        };
        apply(&ui);
        if with_app(|app| app.zap.winws.is_some()) {
            with_app(|app| {
                let _ = app.store.save_settings(&app.settings);
            });
            show_toast(&ui, format!("Стратегия {}", zapret::title_of(&id)));
        } else {
            with_app(|app| {
                app.settings.zapret_strategy = old;
                app.log.system(
                    LogKind::Warning,
                    "Zapret",
                    "Не удалось включить предложенную стратегию".into(),
                );
            });
            apply(&ui);
            show_toast(&ui, "Стратегия не запустилась");
        }
    });
    let weak = ui.as_weak();
    ui.on_zapret_dismiss_suggestion(move || {
        with_app(|app| app.zap.background.suggestion = None);
        refresh(&weak.unwrap());
    });
}

pub(super) fn tick(ui: &AppWindow) {
    if ui.get_state() == 1 || ui.get_restart_guard_active() {
        return;
    }
    let Some((dir, id, original, games, cursor, job)) = with_app(|app| {
        let zap = &mut app.zap;
        let state = &mut zap.background;
        if zap.winws.is_none()
            || zap.busy
            || zap.cancel.is_some()
            || state.job.is_some()
            || state.suggestion.is_some()
            || state.next.is_none_or(|next| next > Instant::now())
        {
            return None;
        }
        let (id, original) = state.current.clone()?;
        state.next = Some(Instant::now() + INTERVAL);
        let cursor = state.cursor;
        state.cursor = state.cursor.wrapping_add(CANDIDATES_PER_RUN);
        let job = Arc::new(Job::default());
        state.job = Some(job.clone());
        app.log.system(
            LogKind::System,
            "Zapret",
            format!("Началась фоновая проверка · {}", zapret::title_of(&id)),
        );
        Some((
            zapret::dir(&app.store.dir),
            id,
            original,
            app.settings.zapret_games_on,
            cursor,
            job,
        ))
    }) else {
        return;
    };

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut entries = Vec::new();
        let result = compare(&dir, &id, &original, games, cursor, &job, &mut entries);
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let current = with_app(|app| {
                let state = &mut app.zap.background;
                if !state
                    .job
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &job))
                {
                    return false;
                }
                state.job = None;
                for (kind, message) in entries {
                    let (title, details) = message.split_once('\n').unwrap_or((&message, ""));
                    app.log.system_with_details(kind, "Zapret", title, details);
                }
                match result {
                    Ok(Some((new, before, after))) => {
                        let text = format!(
                            "{} открывает больше сайтов · {before} → {after} из {}",
                            zapret::title_of(&new),
                            zapret::TARGETS.len()
                        );
                        app.log.system(LogKind::System, "Zapret", text.clone());
                        state.suggestion = Some((new, text));
                    }
                    Err(error) => app.log.system(
                        LogKind::Warning,
                        "Zapret",
                        format!("Фоновая проверка — {error}"),
                    ),
                    Ok(None) => {}
                }
                true
            });
            if current {
                refresh(&ui);
            }
        });
    });
}

fn describe(mask: u8, timings: Vec<std::io::Result<Duration>>, elapsed: Duration) -> String {
    let mut lines = vec![
        format!(
            "{}/{} · проверка за {} мс",
            mask.count_ones(),
            zapret::TARGETS.len(),
            elapsed.as_millis()
        ),
        "Время до HTTP-заголовков без DNS".into(),
    ];
    for ((host, _), result) in zapret::TARGETS.iter().zip(timings) {
        let value = match result {
            Ok(time) => format!("{} мс", time.as_millis()),
            Err(error) => error.to_string(),
        };
        lines.push(format!("{host} · {value}"));
    }
    lines.join("\n")
}

fn compare(
    dir: &Path,
    id: &str,
    args: &[String],
    games: bool,
    cursor: usize,
    job: &Job,
    entries: &mut Vec<(LogKind, String)>,
) -> Result<Option<(String, usize, usize)>, String> {
    let probes = Probes::new().map_err(|e| e.to_string())?;
    let current = zapret_probe::scoped_args(dir, args, true)?;
    let (before, detail) = score(dir, &current, &probes, job)?;
    entries.push((
        LogKind::System,
        format!("Текущая {} · {detail}", zapret::title_of(id)),
    ));
    if before.count_ones() as usize == zapret::TARGETS.len() {
        entries.push((
            LogKind::System,
            "Все адреса доступны, сравнение не требуется".into(),
        ));
        return Ok(None);
    }
    if job.cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let candidates: Vec<_> = zapret::strategies(dir)
        .into_iter()
        .filter(|strategy| strategy.id != id)
        .collect();
    if candidates.is_empty() {
        entries.push((
            LogKind::Warning,
            "Нет других стратегий для сравнения".into(),
        ));
        return Ok(None);
    }
    let lists = dir.join("lists");
    let (exclude, hostlist, ipset) = (
        lists.join(zapret::EXCLUDE_FILE),
        lists.join(zapret::USER_HOSTLIST),
        lists.join(zapret::USER_IPSET),
    );
    let extra = zapret::Extra {
        exclude: Some(&exclude),
        hostlist: Some(&hostlist),
        ipset: Some(&ipset),
        games,
    };
    let mut best = before;
    let mut candidate = None;
    let mut checked = 0;
    for strategy in candidates
        .iter()
        .cycle()
        .skip(cursor % candidates.len())
        .take(CANDIDATES_PER_RUN.min(candidates.len()))
    {
        if job.cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let args = std::fs::read_to_string(&strategy.file)
            .map_err(|e| e.to_string())
            .and_then(|text| zapret::parse_bat(&text, dir, extra))
            .and_then(|args| zapret_probe::scoped_args(dir, &args, true));
        let title = zapret::title_of(&strategy.id);
        let (args, (after, detail)) =
            match args.and_then(|args| score(dir, &args, &probes, job).map(|mask| (args, mask))) {
                Ok(pair) => pair,
                Err(error) => {
                    entries.push((
                        LogKind::Warning,
                        format!("Не удалось проверить {title} · {error}"),
                    ));
                    continue;
                }
            };
        checked += 1;
        let loss = if after & before != before {
            " · потеряны доступные адреса"
        } else {
            ""
        };
        entries.push((LogKind::System, format!("{title}{loss} · {detail}")));
        if after & before == before && after.count_ones() > best.count_ones() {
            best = after;
            candidate = Some((strategy.id.clone(), args));
        }
        if best.count_ones() as usize == zapret::TARGETS.len() {
            break;
        }
    }
    let Some((new, args)) = candidate else {
        entries.push(if checked == 0 {
            (
                LogKind::Warning,
                "Сравнение не состоялось из-за ошибок".into(),
            )
        } else {
            (
                LogKind::System,
                format!("Проверено альтернатив — {checked}. Улучшений без потери адресов нет"),
            )
        });
        return Ok(None);
    };
    let repeat = |args: &[String], name: &str| {
        score(dir, args, &probes, job)
            .map_err(|error| format!("повторная проверка {} · {error}", zapret::title_of(name)))
    };
    let (current_again, detail) = repeat(&current, id)?;
    entries.push((
        LogKind::System,
        format!("Повтор {} · {detail}", zapret::title_of(id)),
    ));
    let (candidate_again, detail) = repeat(&args, &new)?;
    entries.push((
        LogKind::System,
        format!("Повтор {} · {detail}", zapret::title_of(&new)),
    ));
    let before = before | current_again;
    let after = best & candidate_again;
    if after & before != before || after == before {
        entries.push((
            LogKind::System,
            "Повторная проверка не подтвердила преимущество".into(),
        ));
        return Ok(None);
    }
    Ok((!job.cancelled.load(Ordering::Relaxed)).then_some((
        new,
        before.count_ones() as usize,
        after.count_ones() as usize,
    )))
}

fn score(dir: &Path, args: &[String], probes: &Probes, job: &Job) -> Result<(u8, String), String> {
    {
        let mut child = job.child.lock().unwrap();
        if job.cancelled.load(Ordering::Relaxed) {
            return Err("проверка остановлена".into());
        }
        *child = Some(zapret::Winws::start_probe(dir, args)?);
    }
    let started = Instant::now();
    let (mask, timings) = probes.check_timed();
    let elapsed = started.elapsed();
    let mut child = job.child.lock().unwrap();
    match child.take() {
        Some(mut process) => process.exited().map_or_else(
            || Ok((mask, describe(mask, timings, elapsed))),
            |code| Err(format!("тестовый winws завершился (код {code})")),
        ),
        None => Err("тестовый winws остановлен".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_separates_elapsed_time_from_host_results() {
        let mut timings: Vec<_> = zapret::TARGETS
            .iter()
            .map(|_| Ok(Duration::from_millis(138)))
            .collect();
        timings[1] = Err(std::io::Error::other("нет ответа"));
        let report = describe(0b1111101, timings, Duration::from_secs(5));
        let (title, details) = report.split_once('\n').unwrap();
        assert_eq!(title, "6/7 · проверка за 5000 мс");
        assert!(details.contains("gateway.discord.gg · нет ответа"));
        assert_eq!(details.matches(" · 138 мс").count(), 6);
    }

    #[test]
    fn cancellation_logged_only_for_running_job() {
        let mut log = Journal::default();
        let mut state = State {
            job: Some(Arc::new(Job::default())),
            ..Default::default()
        };
        state.reset(&mut log);
        state.reset(&mut log);
        assert_eq!(log.visible(0, "Фоновая проверка отменена", false).len(), 1);
    }
}
