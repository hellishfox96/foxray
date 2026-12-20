//! Windows HTTPS probes on a dedicated set of TCP source ports.

use crate::{sys, zapret};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute2, GetIfEntry2, GetIpForwardTable, MIB_IF_ROW2, MIB_IPFORWARDROW,
    MIB_IPFORWARDTABLE,
};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, AF_INET, IPPROTO_IP, IP_UNICAST_IF, SOCKADDR_INET,
};

const PORTS: std::ops::RangeInclusive<u16> = 46_000..=46_095;
const TIMEOUT: Duration = Duration::from_secs(5);

/// Restrict the engine's native filter to the working or probe traffic.
pub fn scoped_args(dir: &Path, args: &[String], probes: bool) -> Result<Vec<String>, String> {
    if !probes {
        check_port_range()?;
    }
    let lo = PORTS.start();
    let hi = PORTS.end();
    let scope = if probes {
        format!("ip and tcp and ((outbound and tcp.SrcPort >= {lo} and tcp.SrcPort <= {hi}) or (inbound and tcp.DstPort >= {lo} and tcp.DstPort <= {hi}))")
    } else {
        // WinDivert permits negation on individual tests.
        format!("!ip or !tcp or (outbound and (tcp.SrcPort < {lo} or tcp.SrcPort > {hi})) or (inbound and (tcp.DstPort < {lo} or tcp.DstPort > {hi}))")
    };
    let modern = zapret::is_zapret2(dir);
    if modern && args.iter().any(|arg| arg.starts_with("--wf-raw=") || arg.starts_with("--wf-raw-filter=")) {
        return Err("в стратегии уже задан полный или дополнительный фильтр WinDivert".into());
    }
    let mut scoped = args.to_vec();
    if modern {
        scoped.insert(0, format!("--wf-raw-filter={scope}"));
    }
    let bin = dir.join("bin");
    let filter_file = tempfile::Builder::new()
        .prefix("foxray-filter-")
        .tempfile_in(&bin)
        .map_err(|e| e.to_string())?;
    let name = filter_file.path().file_name().unwrap().to_string_lossy();
    let mut command = zapret::windows_command(dir);
    command.arg(format!("--wf-save={name}"));
    zapret::windows_args(&mut command, dir, &scoped);
    let output = zapret::windows_check(&mut command).map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "winws завершил проверку фильтра: {}",
            output.status
        ));
    }
    let filter = std::fs::read_to_string(filter_file.path()).map_err(|e| e.to_string())?;
    let filter = filter
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if filter.is_empty() {
        return Err("winws не вернул фильтр".into());
    }
    if !modern {
        scoped.retain(|arg| !arg.starts_with("--wf-"));
        scoped.insert(0, format!("--wf-raw=({filter}) and ({scope})"));
    }
    Ok(scoped)
}

fn check_port_range() -> Result<(), String> {
    let mut command = Command::new("netsh.exe");
    command.args(["interface", "ipv4", "show", "dynamicport", "tcp"]);
    sys::hide_window(&mut command);
    let output = command.output().map_err(|e| e.to_string())?;
    let values: Vec<_> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.rsplit_once(':')?.1.trim().parse::<u32>().ok())
        .collect();
    let [start, count] = values.as_slice() else {
        return Err("не удалось определить диапазон динамических TCP-портов".into());
    };
    if !output.status.success() || *count == 0 {
        return Err("Windows не вернула диапазон динамических TCP-портов".into());
    }
    let end = start.saturating_add(*count - 1);
    if *start <= u32::from(*PORTS.end()) && end >= u32::from(*PORTS.start()) {
        return Err("порты проверки пересекаются с динамическими TCP-портами".into());
    }
    Ok(())
}

pub struct Probes {
    iface: u32,
    tls: Arc<ClientConfig>,
    urls: Vec<(url::Url, Option<SocketAddrV4>)>,
}

impl Probes {
    pub fn new() -> io::Result<Self> {
        let iface = physical_interface()?;
        let tls = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
                .with_no_client_auth(),
        );
        let urls = zapret::TARGETS
            .iter()
            .map(|(_, url)| {
                let url = url::Url::parse(url).unwrap();
                let addr = (url.host_str().unwrap(), 443)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut iter| {
                        iter.find_map(|addr| {
                            if let SocketAddr::V4(addr) = addr {
                                Some(addr)
                            } else {
                                None
                            }
                        })
                    });
                (url, addr)
            })
            .collect();
        Ok(Self { iface, tls, urls })
    }

    pub fn check(&self) -> u8 {
        self.check_timed().0
    }

    /// Time from TCP connect start to HTTP headers, only after validating the body.
    pub fn check_timed(&self) -> (u8, Vec<io::Result<Duration>>) {
        std::thread::scope(|scope| {
            let results: Vec<_> = self
                .urls
                .iter()
                .map(|(url, addr)| {
                    scope.spawn(move || match addr {
                        Some(addr) => self.get(url, *addr),
                        None => Err(io::Error::other("DNS не вернул IPv4")),
                    })
                })
                .collect();
            let mut mask = 0;
            let timings = results.into_iter().enumerate().map(|(i, handle)| {
                let result = handle.join().unwrap_or_else(|_| Err(io::Error::other("ошибка потока проверки")));
                if result.is_ok() {
                    mask |= 1 << i;
                }
                result
            }).collect();
            (mask, timings)
        })
    }

    fn get(&self, url: &url::Url, addr: SocketAddrV4) -> io::Result<Duration> {
        let source = physical_source(self.iface, *addr.ip())?;
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        let index = self.iface.to_be();
        // Windows expects IP_UNICAST_IF in network byte order.
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&index as *const u32).cast(),
                4,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        PORTS
            .clone()
            .find(|&port| socket.bind(&SocketAddrV4::new(source, port).into()).is_ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrInUse, "нет свободного порта проверки")
            })?;
        let started = Instant::now();
        let deadline = started + TIMEOUT;
        let mut headers = Duration::ZERO;
        socket.connect_timeout(&addr.into(), TIMEOUT)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let host = url.host_str().unwrap();
        let conn = ClientConnection::new(
            self.tls.clone(),
            ServerName::try_from(host.to_owned()).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(conn, TcpStream::from(socket));
        write!(stream, "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 Foxray\r\nConnection: close\r\n\r\n", url.path(), host)?;
        stream.flush()?;
        let mut buffer = [0u8; 8192];
        let mut response = Vec::new();
        let mut body_start = None;
        let mut length = None;
        let mut chunked = false;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            stream.sock.set_read_timeout(Some(remaining))?;
            let n = stream.read(&mut buffer)?;
            if n == 0 {
                return if body_start.is_some() && length.is_none() && !chunked {
                    Ok(headers)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            response.extend_from_slice(&buffer[..n]);
            if body_start.is_none() {
                let Some(end) = response.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
                    if response.len() > 16 * 1024 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    continue;
                };
                let header = std::str::from_utf8(&response[..end]).map_err(io::Error::other)?;
                let mut lines = header.lines();
                let code: u16 = lines
                    .next()
                    .filter(|line| line.starts_with("HTTP/1."))
                    .and_then(|line| line.split_ascii_whitespace().nth(1))
                    .and_then(|code| code.parse().ok())
                    .ok_or(io::ErrorKind::InvalidData)?;
                headers = started.elapsed();
                if code == 204 || code == 304 {
                    return Ok(headers);
                }
                for (name, value) in lines.filter_map(|line| line.split_once(':')) {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse::<usize>().ok();
                    } else if name.eq_ignore_ascii_case("transfer-encoding") {
                        chunked |= value.trim().eq_ignore_ascii_case("chunked");
                    }
                }
                body_start = Some(end + 4);
            }
            let body = &response[body_start.unwrap()..];
            if body.len() >= 64 * 1024
                || (chunked && (body == b"0\r\n\r\n" || body.ends_with(b"\r\n0\r\n\r\n")))
                || (!chunked && length.is_some_and(|length| body.len() >= length))
            {
                return Ok(headers);
            }
        }
    }
}

fn physical_interface() -> io::Result<u32> {
    let mut size = 0;
    unsafe {
        GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size == 0 {
        return Err(io::Error::other("нет таблицы маршрутов IPv4"));
    }
    let mut storage = vec![0u32; (size as usize).div_ceil(4)];
    let table = storage.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
    let rc = unsafe { GetIpForwardTable(table, &mut size, 0) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let (count, rows) = unsafe {
        (
            (*table).dwNumEntries as usize,
            std::ptr::addr_of!((*table).table).cast::<MIB_IPFORWARDROW>(),
        )
    };
    let rows = unsafe { std::slice::from_raw_parts(rows, count) };
    rows.iter()
        .filter(|row| {
            if row.dwForwardDest != 0 || row.dwForwardMask != 0 || row.dwForwardNextHop == 0 {
                return false;
            }
            let mut interface: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
            interface.InterfaceIndex = row.dwForwardIfIndex;
            let found = unsafe { GetIfEntry2(&mut interface) } == 0;
            found
                && interface.OperStatus == 1
                && interface.InterfaceAndOperStatusFlags._bitfield & 1 != 0
        })
        .min_by_key(|row| row.dwForwardMetric1)
        .map(|row| row.dwForwardIfIndex)
        .ok_or_else(|| io::Error::other("нет физического маршрута IPv4"))
}

fn physical_source(iface: u32, target: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let mut destination: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let mut source: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let mut route = unsafe { std::mem::zeroed() };
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(target.octets());
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            iface,
            std::ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let addr = Ipv4Addr::from(unsafe { source.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
    if route.InterfaceIndex == iface && !addr.is_unspecified() && !addr.is_loopback() {
        Ok(addr)
    } else {
        Err(io::Error::other(
            "не удалось выбрать адрес физического интерфейса",
        ))
    }
}
