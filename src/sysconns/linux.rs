use super::{
    meter::{Flow, Shared},
    *,
};
use std::{
    io::{BufRead, BufReader},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};

type Owners = HashMap<u64, (u32, String, String)>;

// Linux uapi inet_diag_req_v2 and inet_diag_msg. Multibyte addresses and
// ports use network order; netlink headers, inode and states use host order.
fn word(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes[..4].try_into().unwrap())
}
fn row(msg: &[u8], udp: bool, owners: &Owners) -> Option<SysConn> {
    if msg.len() < 72 || (!udp && !matches!(msg[1], 1 | 2)) {
        return None;
    }
    let (pid, process, exe) = owners.get(&(word(&msg[68..]) as u64))?;
    let addr = |pos: usize| match msg[0] {
        2 => Some(IpAddr::from(<[u8; 4]>::try_from(&msg[pos..pos + 4]).ok()?)),
        10 => Some(IpAddr::from(<[u8; 16]>::try_from(&msg[pos..pos + 16]).ok()?).to_canonical()),
        _ => None,
    };
    let port = u16::from_be_bytes([msg[6], msg[7]]);
    let ip = addr(24)?;
    if ip.is_loopback() || addr(8)?.is_loopback() {
        return None;
    }
    let remote = if port != 0 && useful(&ip) {
        Some((ip, port))
    } else if udp {
        None
    } else {
        return None;
    };
    Some(SysConn {
        pid: *pid,
        process: process.clone(),
        exe: exe.clone(),
        local_port: u16::from_be_bytes([msg[4], msg[5]]),
        network: if udp { "udp" } else { "tcp" }.into(),
        remote,
        connecting: !udp && msg[1] == 2,
    })
}
pub(super) fn netlink(owners: &Owners) -> Option<Vec<SysConn>> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 250000,
    };
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of_val(&timeout) as _,
        )
    } < 0
    {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    for (seq, (family, proto)) in [(2, 6), (10, 6), (2, 17), (10, 17)].into_iter().enumerate() {
        let mut req = [0u8; 72];
        req[..4].copy_from_slice(&72u32.to_ne_bytes());
        req[4..6].copy_from_slice(&20u16.to_ne_bytes());
        req[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        req[8..12].copy_from_slice(&(seq as u32 + 1).to_ne_bytes());
        req[16] = family;
        req[17] = proto;
        req[20..24].fill(255);
        if unsafe { libc::send(raw, req.as_ptr().cast(), req.len(), 0) } != 72 {
            return None;
        }
        'dump: loop {
            let n = unsafe { libc::recv(raw, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_TRUNC) };
            if n <= 0 || n as usize > buf.len() {
                return None;
            }
            let mut data = &buf[..n as usize];
            while data.len() >= 16 {
                let len = word(data) as usize;
                if len < 16
                    || len > data.len()
                    || word(&data[8..]) != seq as u32 + 1
                    || u16::from_ne_bytes([data[6], data[7]]) & 16 != 0
                {
                    return None;
                }
                match u16::from_ne_bytes([data[4], data[5]]) {
                    3 => break 'dump,
                    2 => return None,
                    20 => {
                        if let Some(r) = row(&data[16..len], proto == 17, owners) {
                            out.push(r)
                        }
                    }
                    _ => {}
                }
                data = data.get((len + 3) & !3..)?;
            }
        }
    }
    Some(out)
}

pub(super) fn interfaces() -> HashMap<String, (u64, u64)> {
    std::fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (name, fields) = line.split_once(':')?;
            let name = name.trim();
            if name == "lo" {
                return None;
            }
            let mut cols = fields.split_whitespace();
            Some((
                name.into(),
                (cols.next()?.parse().ok()?, cols.nth(7)?.parse().ok()?),
            ))
        })
        .collect()
}

pub(super) struct Backend {
    child: Option<Child>,
    live: Arc<AtomicBool>,
    requested: bool,
}
impl Backend {
    pub fn new(events: Shared, extended: bool) -> Self {
        let live = Arc::new(AtomicBool::new(false));
        let mut child = None;
        if extended {
            let mut cmd = Command::new("/usr/bin/pkexec");
            cmd.args([
                "/usr/bin/python3",
                "-I",
                "-u",
                "-c",
                include_str!("monitor_bpf.py"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            if let Ok(mut proc) = cmd.spawn() {
                let stdout = proc.stdout.take().unwrap();
                let ready = live.clone();
                thread::spawn(move || {
                    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                        if line == "READY" {
                            ready.store(true, Ordering::Release);
                            continue;
                        }
                        if let Some(record) = line.strip_prefix("DNS ") {
                            if let Some((addr, name)) = record.split_once(' ') {
                                if let (Ok(ip), Ok(mut batch)) =
                                    (addr.parse::<IpAddr>(), events.lock())
                                {
                                    batch.name(0, ip.to_canonical(), name.into());
                                }
                            }
                            continue;
                        }
                        let mut fields = line.split_whitespace();
                        let mut parse = || -> Option<(bool, u16, IpAddr, u16, u64, u64)> {
                            Some((
                                fields.next()? == "17",
                                fields.next()?.parse().ok()?,
                                fields.next()?.parse().ok()?,
                                fields.next()?.parse().ok()?,
                                fields.next()?.parse().ok()?,
                                fields.next()?.parse().ok()?,
                            ))
                        };
                        if let Some((udp, local, ip, port, d, u)) = parse() {
                            if let Ok(mut batch) = events.lock() {
                                batch.add(
                                    Flow {
                                        udp,
                                        pid: 0,
                                        ip: ip.to_canonical(),
                                        port,
                                        local,
                                    },
                                    d,
                                    u,
                                )
                            }
                        }
                    }
                    ready.store(false, Ordering::Release);
                });
                child = Some(proc);
            }
        }
        Self {
            child,
            live,
            requested: extended,
        }
    }
    pub fn status(&mut self) -> (String, bool) {
        if self.live.load(Ordering::Acquire) {
            ("Linux · eBPF".into(), true)
        } else if self.requested {
            if self
                .child
                .as_mut()
                .is_some_and(|p| matches!(p.try_wait(), Ok(None)))
            {
                ("Запуск eBPF…".into(), false)
            } else {
                ("eBPF недоступен · общий трафик".into(), false)
            }
        } else {
            ("Сокеты Linux · общий трафик".into(), false)
        }
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inet_diag_ipv4() {
        let mut m = [0u8; 72];
        m[0] = 2;
        m[1] = 1;
        m[4..8].copy_from_slice(&[0x80, 0, 1, 187]);
        m[24..28].copy_from_slice(&[192, 0, 2, 1]);
        m[68..].copy_from_slice(&42u32.to_ne_bytes());
        let r = row(
            &m,
            false,
            &HashMap::from([(42, (7, "test".into(), "test".into()))]),
        )
        .unwrap();
        assert_eq!(r.remote, Some(("192.0.2.1".parse().unwrap(), 443)));
        assert_eq!(r.local_port, 32768);
    }
}
