use super::*;
use crate::runner::Conn;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub(super) struct Flow {
    pub udp: bool,
    pub pid: u32,
    pub local: u16,
    pub ip: IpAddr,
    pub port: u16,
}
#[derive(Default)]
pub(super) struct Events {
    pub bytes: HashMap<Flow, (u64, u64)>,
    pub dns: HashMap<(u32, IpAddr), (String, Instant)>,
}
impl Events {
    pub fn add(&mut self, f: Flow, down: u64, up: u64) {
        if !useful(&f.ip) || f.port == 0 || f.local == 0 {
            return;
        }
        if self.bytes.len() >= 32768 && !self.bytes.contains_key(&f) {
            return;
        }
        let b = self.bytes.entry(f).or_default();
        b.0 += down;
        b.1 += up;
    }
    pub fn name(&mut self, pid: u32, ip: IpAddr, name: String) {
        let now = Instant::now();
        if self.dns.len() >= 4096 {
            self.dns.retain(|_, (_, t)| *t > now);
        }
        if self.dns.len() >= 4096 || name.is_empty() || name.len() > 253 {
            return;
        }
        let v = self
            .dns
            .entry((pid, ip))
            .or_insert_with(|| (name.clone(), now));
        if v.1 <= now {
            v.0 = name
        } else if v.0 != name {
            v.0.clear()
        }
        v.1 = now + Duration::from_secs(60);
    }
}
pub(super) type Shared = Arc<Mutex<Events>>;
pub struct Sample {
    pub list: Vec<Conn>,
    pub source: String,
    pub measured: bool,
    pub down: u64,
    pub up: u64,
    pub speed: (u64, u64),
}
struct Entry {
    start: Instant,
    last: Instant,
    down: u64,
    up: u64,
    process: String,
    host: String,
}
#[derive(Default)]
struct Table {
    rows: HashMap<Flow, Entry>,
    totals: (u64, u64),
}
impl Table {
    fn update(&mut self, sockets: Vec<SysConn>, events: &mut Events, now: Instant) -> Vec<Conn> {
        let mut owners = HashMap::new();
        let mut names = HashMap::new();
        let mut active = Vec::new();
        for s in sockets {
            let udp = s.network == "udp";
            names.insert(s.pid, s.process);
            let owner = owners.entry((udp, s.local_port, s.remote)).or_insert(s.pid);
            if *owner != s.pid {
                *owner = 0
            }
            if let Some((ip, port)) = s.remote {
                active.push(Flow {
                    udp,
                    pid: s.pid,
                    local: s.local_port,
                    ip,
                    port,
                });
            }
        }
        let entry = |f: Flow| Entry {
            start: now,
            last: now,
            up: 0,
            down: 0,
            process: String::new(),
            host: f.ip.to_string(),
        };
        for f in &active {
            self.rows.entry(*f).or_insert_with(|| entry(*f)).last = now;
        }
        for (mut f, (d, u)) in events.bytes.drain() {
            if f.pid == 0 {
                f.pid = owners
                    .get(&(f.udp, f.local, Some((f.ip, f.port))))
                    .or_else(|| owners.get(&(f.udp, f.local, None)))
                    .copied()
                    .unwrap_or_default();
            }
            let row = self.rows.entry(f).or_insert_with(|| entry(f));
            row.last = now;
            row.down += d;
            row.up += u;
            self.totals.0 += d;
            self.totals.1 += u;
        }
        self.rows.retain(|f, r| {
            now.duration_since(r.last) < Duration::from_secs(if f.udp { 15 } else { 2 })
        });
        events.dns.retain(|_, (_, t)| *t > now);
        self.rows
            .iter_mut()
            .map(|(f, r)| {
                if let Some(name) = names.get(&f.pid) {
                    r.process.clone_from(name)
                }
                if r.process.is_empty() && f.pid != 0 {
                    r.process = format!("PID {}", f.pid)
                }
                if let Some((host, _)) = events
                    .dns
                    .get(&(f.pid, f.ip))
                    .or_else(|| events.dns.get(&(0, f.ip)))
                {
                    r.host = if host.is_empty() {
                        f.ip.to_string()
                    } else {
                        host.clone()
                    };
                } else {
                    r.host = f.ip.to_string();
                }
                Conn {
                    id: format!("sys:{f:?}"),
                    host: r.host.clone(),
                    port: f.port,
                    network: if f.udp { "udp" } else { "tcp" }.into(),
                    process: r.process.clone(),
                    outbound: "direct".into(),
                    rule: "final".into(),
                    up: r.up,
                    down: r.down,
                    age_secs: Some(now.duration_since(r.start).as_secs()),
                }
            })
            .collect()
    }
}

pub struct Monitor {
    events: Shared,
    backend: platform::Backend,
    table: Table,
    stamp: Instant,
    interfaces: HashMap<String, (u64, u64)>,
}
impl Monitor {
    pub fn new(extended: bool) -> Self {
        let events = Shared::default();
        let backend = platform::Backend::new(events.clone(), extended);
        Self {
            events,
            backend,
            table: Table::default(),
            stamp: Instant::now(),
            interfaces: platform::interfaces(),
        }
    }
    pub fn sample(&mut self) -> Sample {
        let sockets = list();
        let now = Instant::now();
        let seconds = now.duration_since(self.stamp).as_secs_f64().max(0.001);
        self.stamp = now;
        let (source, measured) = self.backend.status();
        let counters = platform::interfaces();
        let before = self.table.totals;
        let mut batch = Events::default();
        if let Ok(mut e) = self.events.lock() {
            std::mem::swap(&mut e.bytes, &mut batch.bytes);
            e.dns.retain(|_, (_, t)| *t > now);
            batch.dns = e.dns.clone();
        }
        if !measured {
            batch.bytes.clear();
            for (k, (d, u)) in &counters {
                if let Some((old_d, old_u)) = self.interfaces.get(k) {
                    self.table.totals.0 += d.saturating_sub(*old_d);
                    self.table.totals.1 += u.saturating_sub(*old_u);
                }
            }
        }
        self.interfaces = counters;
        let list = self.table.update(sockets, &mut batch, now);
        let (down, up) = self.table.totals;
        Sample {
            list,
            source,
            measured,
            down,
            up,
            speed: (
                ((down - before.0) as f64 / seconds) as u64,
                ((up - before.1) as f64 / seconds) as u64,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_peers_expire_without_losing_totals() {
        let mut t = Table::default();
        let mut e = Events::default();
        let now = Instant::now();
        let f = Flow {
            udp: true,
            pid: 0,
            local: 5000,
            ip: "192.0.2.1".parse().unwrap(),
            port: 443,
        };
        let socket = SysConn {
            network: "udp".into(),
            local_port: 5000,
            remote: None,
            connecting: false,
            pid: 1,
            process: "test".into(),
            exe: String::new(),
        };
        e.add(f, 10, 20);
        e.add(Flow { port: 80, ..f }, 30, 40);
        e.name(1, f.ip, "a.test".into());
        let v = t.update(vec![socket], &mut e, now);
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|c| c.process == "test" && c.host == "a.test"));
        e.name(1, f.ip, "b.test".into());
        assert!(t
            .update(vec![], &mut e, now)
            .iter()
            .all(|c| c.host == "192.0.2.1"));
        assert!(t
            .update(vec![], &mut e, now + Duration::from_secs(16))
            .is_empty());
        assert_eq!(t.totals, (40, 60));
    }
}
