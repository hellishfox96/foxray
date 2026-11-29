use std::ffi::c_void;
use std::net::TcpStream;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::time::Duration;

const DNS_TYPE_A: u16 = 1;
const DNS_QUERY_BYPASS_CACHE: u32 = 0x0000_0008;
const DNS_QUERY_NO_HOSTS_FILE: u32 = 0x0000_0040;
const DNS_QUERY_NO_MULTICAST: u32 = 0x0000_0800;
const DNS_QUERY_TREAT_AS_FQDN: u32 = 0x0000_1000;
const DNS_FREE_RECORD_LIST: i32 = 1;

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsQuery_W(
        name: *const u16,
        record_type: u16,
        options: u32,
        servers: *const c_void,
        records: *mut *mut c_void,
        reserved: *mut *mut c_void,
    ) -> i32;
    fn DnsFree(records: *mut c_void, free_type: i32);
}

fn main() {
    let name = std::env::args_os()
        .nth(1)
        .unwrap_or_else(|| "example.com.".into());
    let wide_name: Vec<u16> = name.encode_wide().chain([0]).collect();
    let mut records = null_mut();
    // A null server list lets Windows use its configured system DNS servers.
    let status = unsafe {
        DnsQuery_W(
            wide_name.as_ptr(),
            DNS_TYPE_A,
            DNS_QUERY_BYPASS_CACHE
                | DNS_QUERY_NO_HOSTS_FILE
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_TREAT_AS_FQDN,
            null(),
            &mut records,
            null_mut(),
        )
    };
    if !records.is_null() {
        unsafe { DnsFree(records, DNS_FREE_RECORD_LIST) };
    }
    println!("DNS_STATUS {status} {}", name.to_string_lossy());

    let address = "1.1.1.1:443".parse().unwrap();
    match TcpStream::connect_timeout(&address, Duration::from_secs(5)) {
        Ok(_) => println!("TCP_CONNECTED"),
        Err(error) => println!("TCP_ERROR {}", error.raw_os_error().unwrap_or(-1)),
    }
}
