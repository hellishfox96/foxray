//! Данные карточки трафика. Дуги строятся в координатах 104 × 104.
use super::{AppWindow, TrafficPart, TrafficSummary};
use foxray::runner::{human_bytes, human_speed};
use slint::{ModelRc, SharedString, VecModel};
use std::f64::consts::TAU;

pub const ROUTES: [&str; 4] = ["VPN", "Zapret", "Напрямую", "Прочее"];

pub fn route_index(kind: i32) -> usize {
    match kind {
        0..=2 => kind as usize,
        _ => 3,
    }
}

fn arc(start: f64, length: f64) -> String {
    let point = |angle: f64, radius: f64| {
        format!(
            "{:.3} {:.3}",
            52.0 + radius * angle.sin(),
            52.0 - radius * angle.cos()
        )
    };
    let end = start + length;
    let large = usize::from(length > TAU / 2.0);
    // Внешний и внутренний радиусы отличаются на 12 px. Концы — полукруги.
    format!(
        "M{} A52 52 0 {large} 1 {} A6 6 0 0 1 {} A40 40 0 {large} 0 {} A6 6 0 0 1 {} Z",
        point(start, 52.),
        point(end, 52.),
        point(end, 40.),
        point(start, 40.),
        point(start, 52.)
    )
}

fn summary(values: &[u64; 2]) -> TrafficSummary {
    let total = values.iter().sum::<u64>();
    let n = values.iter().filter(|v| **v > 0).count();
    let gap = 16.0 / 46.0;
    let mut angle = gap / 2.;
    let mut parts = Vec::new();
    for &value in values {
        let fraction = value as f64 / total.max(1) as f64;
        let start = angle;
        let length = (fraction * (TAU - gap * n as f64)).max(0.0001);
        let path = if value == 0 || n == 1 {
            String::new()
        } else {
            let path = arc(start, length);
            angle += length + gap;
            path
        };
        parts.push(TrafficPart {
            start: start as f32,
            end: (start + length) as f32,
            value: human_bytes(value).into(),
            path: path.into(),
            full: n == 1 && value > 0,
        });
    }
    let text = human_bytes(total);
    let (number, unit) = text.split_once(' ').unwrap_or((&text, ""));
    TrafficSummary {
        number: number.into(),
        unit: unit.into(),
        empty: n == 0,
        parts: ModelRc::new(VecModel::from(parts)),
    }
}

// Координаты относительно центра в той же системе, что и у arc().
pub fn ring_hit(data: TrafficSummary, x: f32, y: f32) -> i32 {
    use slint::Model;
    if !(40.0..=52.0).contains(&x.hypot(y)) {
        return -1;
    }
    let angle = x.atan2(-y).rem_euclid(std::f32::consts::TAU);
    let on_cap = |a: f32| (x - 46.0 * a.sin()).hypot(y + 46.0 * a.cos()) <= 6.0;
    for (i, part) in data.parts.iter().enumerate() {
        if part.full
            || (!part.path.is_empty()
                && ((part.start..=part.end).contains(&angle)
                    || on_cap(part.start)
                    || on_cap(part.end)))
        {
            return i as i32;
        }
    }
    -1
}

#[test]
fn ring_hits_match_arcs_and_gaps() {
    let data = summary(&[3, 1]);
    assert_eq!(ring_hit(data.clone(), 46., 0.), 0);
    assert_eq!(ring_hit(data.clone(), -32., -32.), 1);
    assert_eq!(ring_hit(data.clone(), 0., -46.), -1);
    assert_eq!(ring_hit(data.clone(), 4., -46.), 0);
    assert_eq!(ring_hit(data, 0., 0.), -1);
    assert_eq!(ring_hit(summary(&[0, 1]), 46., 0.), 1);
    assert_eq!(ring_hit(summary(&[0, 0]), 46., 0.), -1);
}

pub fn update(ui: &AppWindow, down: u64, up: u64) {
    ui.set_traffic_volume(summary(&[down, up]));
}

fn split_speed(s: String) -> (SharedString, SharedString) {
    match s.rsplit_once(' ') {
        Some((n, u)) => (n.into(), u.into()),
        None => (s.into(), "".into()),
    }
}

const SAMPLES: usize = 40;

pub struct SpeedHistory {
    down: [u64; SAMPLES],
    up: [u64; SAMPLES],
}

impl Default for SpeedHistory {
    fn default() -> Self {
        Self {
            down: [0; SAMPLES],
            up: [0; SAMPLES],
        }
    }
}

fn sparkline(samples: &[u64; SAMPLES], peak: u64) -> SharedString {
    use std::fmt::Write;
    let mut path = String::with_capacity(SAMPLES * 14);
    for (i, &v) in samples.iter().enumerate() {
        let x = 220.0 * i as f64 / (SAMPLES - 1) as f64;
        let y = 73.0 - 72.0 * v as f64 / peak.max(1) as f64;
        write!(path, "{}{x:.1} {y:.1} ", if i == 0 { 'M' } else { 'L' }).unwrap();
    }
    path.into()
}

impl SpeedHistory {
    fn push(&mut self, down: u64, up: u64) -> u64 {
        for (samples, value) in [(&mut self.down, down), (&mut self.up, up)] {
            samples.rotate_left(1);
            samples[SAMPLES - 1] = value;
        }
        self.down.iter().chain(&self.up).copied().max().unwrap_or(0)
    }

    pub fn show(&mut self, ui: &AppWindow, down: u64, up: u64) {
        let peak = self.push(down, up);
        ui.set_down_path(sparkline(&self.down, peak));
        ui.set_up_path(sparkline(&self.up, peak));
        let (num, unit) = split_speed(human_speed(down));
        ui.set_down_num(num);
        ui.set_down_unit(unit);
        let (num, unit) = split_speed(human_speed(up));
        ui.set_up_num(num);
        ui.set_up_unit(unit);
        ui.set_down_bits(format!("{:.1}", down as f64 / 125000.).into());
        ui.set_up_bits(format!("{:.1}", up as f64 / 125000.).into());
    }
}

#[test]
fn speed_lines_share_scale_and_drop_old_peaks() {
    let mut history = SpeedHistory::default();
    let peak = history.push(2048, 4096);
    assert!(sparkline(&history.up, peak).ends_with("L220.0 1.0 "));
    assert!(sparkline(&history.down, peak).ends_with("L220.0 37.0 "));
    for _ in 1..SAMPLES {
        assert_eq!(history.push(0, 0), 4096);
    }
    assert_eq!(history.push(0, 0), 0);
    assert_eq!(sparkline(&history.up, 0).matches(" 73.0 ").count(), SAMPLES);
}

#[test]
fn empty_and_single_directions_have_no_phantom_segments() {
    use slint::Model;
    let empty = summary(&[0, 0]);
    assert!(empty.empty);
    assert_eq!(empty.parts.row_count(), 2);
    let single = summary(&[0, 1]);
    assert!(single.parts.row_data(1).unwrap().full);
    assert_eq!(single.number, "1");
    let pair = summary(&[3, 1]);
    assert_eq!(pair.parts.row_data(0).unwrap().value, "3 Б");
    assert!(!pair.parts.row_data(1).unwrap().path.is_empty());
}
