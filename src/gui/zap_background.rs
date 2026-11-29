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
    pub(super) fn reset(&mut self) {
        if let Some(job) = self.job.take() {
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
        let result = compare(&dir, &id, &original, games, cursor, &job);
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

fn compare(
    dir: &Path,
    id: &str,
    args: &[String],
    games: bool,
    cursor: usize,
    job: &Job,
) -> Result<Option<(String, usize, usize)>, String> {
    let probes = Probes::new().map_err(|e| e.to_string())?;
    let current = zapret_probe::scoped_args(dir, args, true)?;
    let before = score(dir, &current, &probes, job)?;
    if before.count_ones() as usize == zapret::TARGETS.len()
        || job.cancelled.load(Ordering::Relaxed)
    {
        return Ok(None);
    }
    let candidates: Vec<_> = zapret::strategies(dir)
        .into_iter()
        .filter(|strategy| strategy.id != id)
        .collect();
    if candidates.is_empty() {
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
        let Ok(args) = args else { continue };
        let Ok(after) = score(dir, &args, &probes, job) else {
            continue;
        };
        if after & before == before && after.count_ones() > best.count_ones() {
            best = after;
            candidate = Some((strategy.id.clone(), args));
        }
        if best.count_ones() as usize == zapret::TARGETS.len() {
            break;
        }
    }
    let Some((new, args)) = candidate else {
        return Ok(None);
    };
    let before = before | score(dir, &current, &probes, job)?;
    let after = best & score(dir, &args, &probes, job)?;
    Ok(
        (!job.cancelled.load(Ordering::Relaxed) && after & before == before && after != before)
            .then_some((
                new,
                before.count_ones() as usize,
                after.count_ones() as usize,
            )),
    )
}

fn score(dir: &Path, args: &[String], probes: &Probes, job: &Job) -> Result<u8, String> {
    {
        let mut child = job.child.lock().unwrap();
        if job.cancelled.load(Ordering::Relaxed) {
            return Err("проверка остановлена".into());
        }
        *child = Some(zapret::Winws::start_probe(dir, args)?);
    }
    let score = probes.check();
    let mut child = job.child.lock().unwrap();
    match child.take() {
        Some(mut process) => process.exited().map_or(Ok(score), |code| {
            Err(format!("тестовый winws завершился (код {code})"))
        }),
        None => Err("тестовый winws остановлен".into()),
    }
}
