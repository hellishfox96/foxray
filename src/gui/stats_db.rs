//! Хранилище принадлежит одному фоновому потоку. Время в БД — Unix, границы дней локальные.
use chrono::{DateTime, Days, Local};
use foxray::runner::human_bytes;
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub type Batch = BTreeMap<(i64, i32, String, i64), Sample>;
pub const TOTAL: i32 = 0;
pub const SESSION: i32 = 1;
pub const APP: i32 = 2;
pub const ROUTE: i32 = 3;
pub const PING: i32 = 4;
pub const IP: i32 = 5;
#[derive(Default)]
pub struct Sample {
    pub down: u64,
    pub up: u64,
    pub seconds: u64,
    pub peak_down: u64,
    pub peak_up: u64,
    pub count: u64,
    pub failed: u64,
    pub end: i32,
}
#[derive(Default)]
pub struct Report {
    pub down: u64,
    pub up: u64,
    pub seconds: u64,
    pub count: u64,
    pub failed: u64,
    pub peak_down: u64,
    pub peak_up: u64,
    pub chart: Vec<(String, u64, u64)>,
    pub rows: Vec<(String, String)>,
    pub size: u64,
}
pub fn duration(s: u64) -> String {
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}
fn traffic(d: u64, u: u64) -> String {
    format!("↓ {}   ↑ {}", human_bytes(d), human_bytes(u))
}
fn time(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&Local).format("%d.%m.%y %H:%M").to_string())
        .unwrap_or_default()
}
pub fn start(now: DateTime<Local>, period: i32) -> i64 {
    if period == 3 {
        return 0;
    }
    if period == 4 {
        return (now.timestamp() - 3600) / 60 * 60;
    }
    let days = match period {
        1 => 6,
        2 => 29,
        _ => 0,
    };
    (now.date_naive() - Days::new(days))
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(Local)
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or_else(|| now.timestamp() - 86400 * (days as i64 + 1))
}
pub fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS samples(
    t INTEGER, kind INTEGER, label TEXT, sid INTEGER,
    d INTEGER,u INTEGER,secs INTEGER,pd INTEGER,pu INTEGER,n INTEGER,bad INTEGER,ending INTEGER,
    PRIMARY KEY(kind,t,label,sid)) WITHOUT ROWID;",
    )?;
    Ok(db)
}
const MERGE:&str=" ON CONFLICT(kind,t,label,sid) DO UPDATE SET
d=d+excluded.d,u=u+excluded.u,secs=secs+excluded.secs,
pd=max(pd,excluded.pd),pu=max(pu,excluded.pu),n=n+excluded.n,bad=bad+excluded.bad,ending=max(ending,excluded.ending)";
pub fn save(db: &mut Connection, data: &Batch) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let tx = db.transaction()?;
    {
        let mut insert = tx.prepare(&format!(
            "INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?){MERGE}"
        ))?;
        for ((t, k, name, sid), v) in data {
            insert.execute(params![
                t,
                k,
                name,
                sid,
                v.down,
                v.up,
                v.seconds,
                v.peak_down,
                v.peak_up,
                v.count,
                v.failed,
                v.end
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}
pub fn clear(db: &mut Connection, since: i64, mask: i32) -> Result<()> {
    if mask == 0 {
        return Err("Не выбрано ни одной категории".into());
    }
    db.execute(
        "DELETE FROM samples WHERE t>=?1 AND (?2 & (1 << kind))!=0",
        params![since, mask],
    )?;
    db.execute_batch("VACUUM")?;
    Ok(())
}
fn bytes(db: &Connection, used: bool) -> Result<u64> {
    let pages: u64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: u64 = if used {
        db.query_row("PRAGMA freelist_count", [], |r| r.get(0))?
    } else {
        0
    };
    Ok((pages - free) * db.query_row("PRAGMA page_size", [], |r| r.get::<_, u64>(0))?)
}
pub fn maintain(db: &mut Connection, days: i64, limit: u64, compact: bool) -> Result<()> {
    let now = Local::now();
    let tx = db.transaction()?;
    let cutoff = (now.date_naive() - Days::new(days as u64 - 1))
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(Local)
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or(now.timestamp() - days * 86400);
    tx.execute("DELETE FROM samples WHERE kind>0 AND t<?", [cutoff])?;
    // За первые сутки оставляем минуты, затем часы. Старые общие итоги сводим по дням.
    for (until, unit, filter) in [
        (now.timestamp() - 86400, "%H:00:00", "kind BETWEEN 0 AND 3"),
        (cutoff, "00:00:00", "kind=0"),
    ] {
        let bucket =
            format!("unixepoch(strftime('%Y-%m-%d {unit}',t,'unixepoch','localtime'),'utc')");
        tx.execute_batch(&format!("CREATE TEMP TABLE roll AS SELECT {bucket} AS slot,kind,label,sid,sum(d),sum(u),sum(secs),max(pd),max(pu),sum(n),sum(bad),max(ending)
           FROM samples WHERE {filter} AND t<{until} AND t!={bucket} GROUP BY slot,kind,label,sid;
           DELETE FROM samples WHERE {filter} AND t<{until} AND t!={bucket};
           INSERT INTO samples SELECT * FROM roll WHERE true {MERGE};
           DROP TABLE roll;"))?;
    }
    tx.commit()?;
    trim(db, limit, compact)
}
pub fn trim(db: &mut Connection, limit: u64, compact: bool) -> Result<()> {
    let full = bytes(db, false)? > limit;
    if full {
        let tx = db.transaction()?;
        // Не захватывать общие итоги последней неполной порцией подробных записей.
        for filter in ["kind>0", "kind=0"] {
            while bytes(&tx, true)? > limit * 9 / 10 {
                let removed = tx.execute(
                    &format!(
                        "DELETE FROM samples WHERE (kind,t,label,sid) IN
                    (SELECT kind,t,label,sid FROM samples WHERE {filter} ORDER BY t LIMIT 2048)"
                    ),
                    [],
                )?;
                if removed == 0 {
                    break;
                }
            }
        }
        tx.commit()?;
    }
    if full || (compact && bytes(db, false)? > bytes(db, true)? + 65536) {
        db.execute_batch("VACUUM")?;
    }
    Ok(())
}
pub fn report(db: &Connection, period: i32, section: i32, active: i64) -> Result<Report> {
    let now = Local::now();
    let since = start(now, period);
    let mut out = db.query_row(
        "SELECT coalesce(sum(d),0),coalesce(sum(u),0),coalesce(sum(secs),0),
        coalesce(max(pd),0),coalesce(max(pu),0),coalesce(sum(n),0),coalesce(sum(bad),0)
        FROM samples WHERE kind=0 AND t>=?",
        [since],
        |r| {
            Ok(Report {
                down: r.get(0)?,
                up: r.get(1)?,
                seconds: r.get(2)?,
                peak_down: r.get(3)?,
                peak_up: r.get(4)?,
                count: r.get(5)?,
                failed: r.get(6)?,
                ..Default::default()
            })
        },
    )?;
    out.size = bytes(db, false)?;
    let fmt = match period {
        0 => "%H:00",
        3 => "%Y-%m",
        _ => "%d.%m",
    };
    let mut points = BTreeMap::new();
    if period == 0 {
        for h in 0..24 {
            points.insert(format!("{h:02}:00"), (0, 0));
        }
    }
    let mut stmt=db.prepare("SELECT strftime(?1,t,'unixepoch','localtime'),sum(d),sum(u) FROM samples WHERE kind=0 AND t>=?2 GROUP BY 1 ORDER BY min(t)")?;
    for row in stmt.query_map(params![fmt, since], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u64>(1)?,
            r.get::<_, u64>(2)?,
        ))
    })? {
        let (s, d, u) = row?;
        points.insert(s, (d, u));
    }
    out.chart = match period {
        1 | 2 => (0..if period == 1 { 7 } else { 30 })
            .rev()
            .map(|i| {
                let label = (now.date_naive() - Days::new(i))
                    .format("%d.%m")
                    .to_string();
                let (d, u) = points.remove(&label).unwrap_or_default();
                (label, d, u)
            })
            .collect(),
        _ => points
            .into_iter()
            .rev()
            .take(24)
            .map(|(l, (d, u))| (l, d, u))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect(),
    };
    let (k, group, order) = match section {
        1 => (SESSION, "sid,label", "max(t) DESC,sid DESC"),
        2 => (APP, "label", "sum(d+u) DESC"),
        3 => (ROUTE, "label", "sum(d+u) DESC"),
        4 => (PING, "t,label", "t DESC"),
        5 => (IP, "t,label", "t DESC"),
        _ => (SESSION, "label", "sum(d+u) DESC"),
    };
    let mut query=db.prepare(&format!("SELECT label,sum(d),sum(u),sum(secs),sum(n),sum(bad),max(ending),max(sid),max(t) FROM samples WHERE kind=? AND t>=? GROUP BY {group} ORDER BY {order} LIMIT 100"))?;
    let mut rows = query.query(params![k, since])?;
    while let Some(r) = rows.next()? {
        let label: String = r.get(0)?;
        let d: u64 = r.get(1)?;
        let u: u64 = r.get(2)?;
        let secs = duration(r.get(3)?);
        let n: u64 = r.get(4)?;
        let bad: u64 = r.get(5)?;
        let end: i32 = r.get(6)?;
        let id: i64 = r.get(7)?;
        let last = time(r.get(8)?);
        let volume = traffic(d, u);
        out.rows.push(match section {
            0 => (label, format!("{volume}   ·   {secs}")),
            1 => {
                let status = match end {
                    1 => "Завершено",
                    2 => "Обрыв",
                    3 => "Учёт остановлен",
                    _ if id == active => "Активно",
                    _ => "Прервано",
                };
                (
                    format!("{} · {label}", time(id / 1000)),
                    format!("{status} · {secs} · {volume}"),
                )
            }
            4 => (
                format!("{last} · {label}"),
                if n > bad {
                    format!("{} мс · ошибок {bad} из {n}", d / (n - bad))
                } else {
                    "Нет ответа".into()
                },
            ),
            5 => (label, last),
            _ => (label, volume),
        });
    }
    Ok(out)
}
pub fn export(db: &Connection, dir: &Path, since: i64) -> Result<String> {
    let name = format!(
        "statistics-{}.csv",
        Local::now().format("%Y%m%d-%H%M%S-%3f")
    );
    let mut file = std::io::BufWriter::new(std::fs::File::create_new(dir.join(&name))?);
    writeln!(file,"\u{feff}Дата;Категория;Метка;Сеанс;Получено_байт;Отправлено_байт;Секунды;Пик_вход;Пик_выход;Количество;Ошибки;Завершение;Задержка_мс")?;
    let mut q = db.prepare("SELECT * FROM samples WHERE t>=? ORDER BY t,kind")?;
    let mut rows = q.query([since])?;
    while let Some(r) = rows.next()? {
        let kind: usize = r.get(1)?;
        let label = r
            .get::<_, String>(2)?
            .replace('"', "\"\"")
            .replace(['\r', '\n'], " ");
        let prefix = if label.trim_start().starts_with(['=', '+', '-', '@']) {
            "'"
        } else {
            ""
        };
        let kind_name = [
            "Итого",
            "Сессия",
            "Приложение",
            "Маршрут",
            "Задержка",
            "Внешний IP",
        ][kind];
        write!(
            file,
            "{};{};\"{}{}\"",
            time(r.get(0)?),
            kind_name,
            prefix,
            label
        )?;
        for i in 3..12 {
            write!(
                file,
                ";{}",
                if kind == 4 && i == 4 {
                    0
                } else {
                    r.get::<_, i64>(i)?
                }
            )?;
        }
        let success = r.get::<_, u64>(9)?.saturating_sub(r.get(10)?);
        writeln!(
            file,
            ";{}",
            if kind == 4 && success > 0 {
                (r.get::<_, u64>(4)? / success).to_string()
            } else {
                String::new()
            }
        )?;
    }
    file.flush()?;
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_persists_rolls_up_and_clears_selectively() -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "foxray-stat-{}-{}",
            std::process::id(),
            Local::now().timestamp_micros()
        ));
        std::fs::create_dir(&path)?;
        let file = path.join("statistics.db");
        let mut db = open(&file)?;
        let now = Local::now().timestamp() / 60 * 60;
        let old = now - 120 * 86400;
        let mut b = Batch::new();
        for t in [old, old + 60, now] {
            for k in [TOTAL, SESSION, APP, ROUTE, PING, IP] {
                b.insert(
                    (
                        t,
                        k,
                        if k == APP {
                            "=test".into()
                        } else {
                            "test".into()
                        },
                        0,
                    ),
                    Sample {
                        down: 100,
                        up: 10,
                        count: 1,
                        ..Default::default()
                    },
                );
            }
        }
        save(&mut db, &b)?;
        save(&mut db, &b)?;
        drop(db);
        let mut db = open(&file)?;
        maintain(&mut db, 90, 1048576, true)?;
        maintain(&mut db, 90, 1048576, true)?;
        let all = report(&db, 3, 2, 0)?;
        assert_eq!((all.down, all.up), (600, 60));
        assert_eq!(all.rows.len(), 1);
        assert_eq!(
            db.query_row("SELECT count(*) FROM samples WHERE kind>0", [], |r| r
                .get::<_, usize>(0))?,
            5
        );
        assert_eq!(report(&db, 0, 0, 0)?.down, 200);
        assert_eq!(report(&db, 1, 1, 0)?.chart.len(), 7);
        let csv = path.join(export(&db, &path, 0)?);
        assert!(std::fs::read_to_string(&csv)?.contains("'=test"));
        clear(&mut db, now, 1 << APP)?;
        assert!(report(&db, 3, 2, 0)?.rows.is_empty());
        assert_eq!(report(&db, 3, 0, 0)?.down, 600);
        clear(&mut db, now, 63)?;
        assert_eq!(report(&db, 3, 0, 0)?.down, 400);
        clear(&mut db, 0, 63)?;
        assert_eq!(report(&db, 3, 0, 0)?.down, 0);
        drop(db);
        std::fs::remove_file(csv)?;
        std::fs::remove_file(file)?;
        std::fs::remove_dir(path)?;
        Ok(())
    }
    #[test]
    fn size_cap_reclaims_pages() -> Result<()> {
        let mut db = open(Path::new(":memory:"))?;
        let mut b = Batch::new();
        for i in 0..6000 {
            b.insert((i, APP, "test.exe".into(), 0), Sample::default());
        }
        b.insert(
            (0, TOTAL, String::new(), 0),
            Sample {
                down: 10,
                ..Default::default()
            },
        );
        save(&mut db, &b)?;
        trim(&mut db, 65536, false)?;
        assert!(bytes(&db, false)? <= 65536);
        assert_eq!(report(&db, 3, 0, 0)?.down, 10);
        Ok(())
    }
}
