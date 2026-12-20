use super::{
    meter::{Flow, Shared},
    *,
};
use std::{
    mem::{size_of, zeroed},
    ptr::{null, null_mut},
    thread,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::*,
        System::Diagnostics::{Etw::*, ToolHelp::*},
    },
};

fn names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut p);
        while ok != 0 {
            let n = p
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(p.szExeFile.len());
            out.insert(p.th32ProcessID, String::from_utf16_lossy(&p.szExeFile[..n]));
            ok = Process32NextW(snap, &mut p);
        }
        CloseHandle(snap);
    }
    out
}

pub(super) fn sockets() -> Vec<SysConn> {
    let names = names();
    let mut out = Vec::new();
    let port = |v: u32| u16::from_be(v as u16);
    let mut add = |pid: u32, local: u32, remote: Option<(IpAddr, u16)>, state: u32| {
        if pid == 0
            || remote.is_some_and(|(ip, p)| !useful(&ip) || p == 0 || !matches!(state, 3..=5))
        {
            return;
        }
        let process = names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("PID {pid}"));
        out.push(SysConn {
            pid,
            process: process.clone(),
            exe: process,
            network: if remote.is_some() { "tcp" } else { "udp" }.into(),
            local_port: port(local),
            remote,
            connecting: state == 3,
        });
    };
    // All four OWNER_PID row layouts are DWORD aligned. Retry if the table grows.
    for (af, tcp) in [(2, true), (23, true), (2, false), (23, false)] {
        let mut buf = vec![0u32; 4096];
        for _ in 0..3 {
            let mut bytes = (buf.len() * 4) as u32;
            let ptr = buf.as_mut_ptr().cast();
            let code = unsafe {
                if tcp {
                    GetExtendedTcpTable(ptr, &mut bytes, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
                } else {
                    GetExtendedUdpTable(ptr, &mut bytes, 0, af, UDP_TABLE_OWNER_PID, 0)
                }
            };
            if code == 122 && bytes <= 32 * 1024 * 1024 {
                buf.resize(bytes.div_ceil(4) as usize, 0);
                continue;
            }
            if code != 0 {
                break;
            }
            macro_rules! rows {
                ($ty:ty) => {
                    unsafe {
                        std::slice::from_raw_parts(
                            buf.as_ptr().add(1).cast::<$ty>(),
                            (buf[0] as usize).min((buf.len() - 1) * 4 / size_of::<$ty>()),
                        )
                    }
                };
            }
            match (af, tcp) {
                (2, true) => {
                    for r in rows!(MIB_TCPROW_OWNER_PID) {
                        add(
                            r.dwOwningPid,
                            r.dwLocalPort,
                            Some((r.dwRemoteAddr.to_ne_bytes().into(), port(r.dwRemotePort))),
                            r.dwState,
                        )
                    }
                }
                (_, true) => {
                    for r in rows!(MIB_TCP6ROW_OWNER_PID) {
                        add(
                            r.dwOwningPid,
                            r.dwLocalPort,
                            Some((r.ucRemoteAddr.into(), port(r.dwRemotePort))),
                            r.dwState,
                        )
                    }
                }
                (2, false) => {
                    for r in rows!(MIB_UDPROW_OWNER_PID) {
                        add(r.dwOwningPid, r.dwLocalPort, None, 0)
                    }
                }
                (_, false) => {
                    for r in rows!(MIB_UDP6ROW_OWNER_PID) {
                        add(r.dwOwningPid, r.dwLocalPort, None, 0)
                    }
                }
            }
            break;
        }
    }
    out
}
pub(super) fn interfaces() -> HashMap<String, (u64, u64)> {
    let mut out = HashMap::new();
    unsafe {
        let mut table = null_mut();
        if GetIfTable2(&mut table) == 0 {
            for r in
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
            {
                if r.Type != 24 && r.OperStatus == 1 {
                    out.insert(r.InterfaceIndex.to_string(), (r.InOctets, r.OutOctets));
                }
            }
            FreeMibTable(table.cast());
        }
    }
    out
}

fn decode(data: &[u8], op: u8, udp: bool) -> Option<(Flow, u64, u64)> {
    let (width, recv) = match op {
        10 => (4, false),
        11 => (4, true),
        26 => (16, false),
        27 => (16, true),
        _ => return None,
    };
    if data.len() < 12 + 2 * width {
        return None;
    }
    let pid = u32::from_le_bytes(data[..4].try_into().ok()?);
    let bytes = u32::from_le_bytes(data[4..8].try_into().ok()?) as u64;
    let start = 8 + if recv { width } else { 0 };
    let ip = if width == 4 {
        IpAddr::from(<[u8; 4]>::try_from(&data[start..start + 4]).ok()?)
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&data[start..start + 16]).ok()?).to_canonical()
    };
    let p = 8 + 2 * width;
    let dest = u16::from_be_bytes([data[p], data[p + 1]]);
    let src = u16::from_be_bytes([data[p + 2], data[p + 3]]);
    let (local, port, down, up) = if recv {
        (dest, src, bytes, 0)
    } else {
        (src, dest, 0, bytes)
    };
    Some((
        Flow {
            udp,
            pid,
            ip,
            local,
            port,
        },
        down,
        up,
    ))
}

const DNS: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
unsafe fn field(r: *const EVENT_RECORD, key: &str) -> Option<String> {
    let wide: Vec<_> = key.encode_utf16().chain([0]).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut buf = [0u16; 2048];
    if TdhGetProperty(r, 0, null(), 1, &desc, 4096, buf.as_mut_ptr().cast()) != 0 {
        return None;
    }
    Some(String::from_utf16_lossy(
        &buf[..buf.iter().position(|x| *x == 0)?],
    ))
}
unsafe extern "system" fn record(ptr: *mut EVENT_RECORD) {
    let r = &*ptr;
    let h = &r.EventHeader;
    let g = &h.ProviderId;
    let events = &*(r.UserContext as *const Shared);
    if same(g, &DNS) && h.EventDescriptor.Id == 3008 {
        if let (Some(name), Some(values)) = (field(ptr, "QueryName"), field(ptr, "QueryResults")) {
            if let Ok(mut e) = events.lock() {
                for val in values.split(';') {
                    if let Ok(ip) = val.trim().parse::<IpAddr>() {
                        e.name(
                            h.ProcessId,
                            ip.to_canonical(),
                            name.trim_end_matches('.').to_lowercase(),
                        );
                    }
                }
            }
        }
        return;
    }
    let udp = same(g, &UdpIpGuid);
    if (!udp && !same(g, &TcpIpGuid)) || r.UserData.is_null() || h.EventDescriptor.Version < 2 {
        return;
    }
    let data = std::slice::from_raw_parts(r.UserData.cast::<u8>(), r.UserDataLength as usize);
    if let Some((flow, d, u)) = decode(data, h.EventDescriptor.Opcode, udp) {
        if let Ok(mut e) = events.lock() {
            e.add(flow, d, u)
        }
    }
}

#[repr(C)]
struct Properties {
    p: EVENT_TRACE_PROPERTIES,
    space: [u16; 1024],
}
fn props() -> Properties {
    let mut opts: Properties = unsafe { zeroed() };
    let p = &mut opts.p;
    p.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.Wnode.ClientContext = 1;
    p.Wnode.Guid = GUID::from_u128(0x5ca8fa97_2d45_4ab6_b346_21300b558393);
    p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    p.FlushTimer = 1;
    p.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
    p.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    opts
}
pub(super) struct Backend {
    session: Option<CONTROLTRACE_HANDLE>,
    worker: Option<thread::JoinHandle<()>>,
    failure: u32,
}
impl Backend {
    pub fn new(events: Shared, _: bool) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || unsafe {
            let mut name: Vec<u16> = "Foxray.Network".encode_utf16().chain([0]).collect();
            let mut opts = props();
            let mut session = zeroed();
            let code = StartTraceW(&mut session, name.as_ptr(), &mut opts.p);
            if code != 0 {
                let _ = tx.send(Err(code));
                return;
            }
            EnableTraceEx2(session, &DNS, 1, 5, 0, 0, 0, null());
            let mut log: EVENT_TRACE_LOGFILEW = zeroed();
            log.LoggerName = name.as_mut_ptr();
            log.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log.Anonymous2.EventRecordCallback = Some(record);
            // ProcessTrace invokes callbacks synchronously. Context stays alive through CloseTrace.
            log.Context = std::ptr::addr_of!(events).cast_mut().cast();
            let trace = OpenTraceW(&mut log);
            if trace.Value == u64::MAX {
                let _ = tx.send(Err(windows_sys::Win32::Foundation::GetLastError()));
                ControlTraceW(session, null(), &mut opts.p, EVENT_TRACE_CONTROL_STOP);
                return;
            }
            let _ = tx.send(Ok(session));
            ProcessTrace(&trace, 1, null(), null());
            CloseTrace(trace);
            ControlTraceW(session, null(), &mut opts.p, EVENT_TRACE_CONTROL_STOP);
            drop(events);
        });
        let result = rx.recv().unwrap_or(Err(1));
        Self {
            failure: result.err().unwrap_or(0),
            session: result.ok(),
            worker: Some(worker),
        }
    }
    pub fn status(&self) -> (String, bool) {
        if self.session.is_some() && self.worker.as_ref().is_some_and(|w| !w.is_finished()) {
            ("Windows · ETW".into(), true)
        } else {
            (
                format!("IP Helper · общий трафик (ETW {})", self.failure),
                false,
            )
        }
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            unsafe {
                ControlTraceW(session, null(), &mut props().p, EVENT_TRACE_CONTROL_STOP);
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_pair() {
        let send = [
            42, 0, 0, 0, 128, 0, 0, 0, 1, 2, 3, 4, 10, 0, 0, 1, 1, 187, 0x80, 0,
        ];
        let recv = [
            42, 0, 0, 0, 64, 0, 0, 0, 10, 0, 0, 1, 1, 2, 3, 4, 0x80, 0, 1, 187,
        ];
        let (f, d, u) = decode(&send, 10, true).unwrap();
        assert_eq!((f.port, f.local, d, u), (443, 32768, 0, 128));
        assert_eq!(decode(&recv, 11, true), Some((f, 64, 0)));
        assert_eq!(decode(&send, 26, true), None);
    }
    #[test]
    fn passive_session_lifecycle() {
        for _ in 0..2 {
            let mut monitor = Monitor::new(false);
            let first = monitor.sample();
            std::thread::sleep(std::time::Duration::from_millis(1200));
            let next = monitor.sample();
            eprintln!(
                "{} · rows={} · measured={}",
                next.source,
                next.list.len(),
                next.measured
            );
            assert!(next.down >= first.down && next.up >= first.up);
            assert!(next.list.iter().all(|c| c.outbound == "direct"));
        }
    }
    #[test]
    fn snapshot() {
        let _ = sockets();
        let _ = interfaces();
    }
}
