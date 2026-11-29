//! Временная блокировка исходящих IPv4/IPv6 на время замены TUN.

#[cfg(windows)]
mod platform {
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    const SUBLAYER: GUID = GUID::from_u128(0x5519eef2_2725_4f98_833b_382b0105211d);

    pub struct RestartGuard(HANDLE);

    impl RestartGuard {
        pub fn start() -> Result<Self, String> {
            // Динамическая сессия: Windows удаляет её фильтры при закрытии процесса.
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = 2000;
            let mut handle = null_mut();
            check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) })?;
            let guard = Self(handle);

            // Оба семейства адресов блокируются одной транзакцией.
            check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
            let mut name: Vec<u16> = "Foxray VPN restart".encode_utf16().chain([0]).collect();
            let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = name.as_mut_ptr();
            sublayer.weight = u16::MAX;
            check(unsafe { FwpmSubLayerAdd0(handle, &sublayer, null_mut()) })?;

            let mut outside_loopback = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_NONE_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
                },
            };
            // Фильтрация пакетов также останавливает уже открытые соединения.
            for layer in [FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V6] {
                let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
                filter.displayData.name = name.as_mut_ptr();
                filter.layerKey = layer;
                filter.subLayerKey = SUBLAYER;
                filter.action.r#type = FWP_ACTION_BLOCK;
                filter.numFilterConditions = 1;
                filter.filterCondition = &mut outside_loopback;
                check(unsafe { FwpmFilterAdd0(handle, &filter, null_mut(), null_mut()) })?;
            }
            check(unsafe { FwpmTransactionCommit0(handle) })?;
            Ok(guard)
        }
    }

    impl Drop for RestartGuard {
        fn drop(&mut self) {
            unsafe { FwpmEngineClose0(self.0) };
        }
    }

    fn check(code: u32) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("Windows Filtering Platform: 0x{code:08X}"))
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use crate::nfq::{find_tool, nft};
    use std::io::{self, BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, Command, Stdio};

    pub struct RestartGuard {
        child: Child,
        stdin: Option<ChildStdin>,
    }

    impl RestartGuard {
        pub fn start() -> Result<Self, String> {
            let exe = crate::sys::self_exe().map_err(|e| e.to_string())?;
            let pkexec = find_tool("pkexec").ok_or("не найден pkexec")?;
            let _one = crate::sys::PKEXEC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut child = Command::new(pkexec)
                .arg(exe)
                .arg("--rule-restart-guard")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("pkexec: {e}"))?;
            let mut output = BufReader::new(child.stdout.take().expect("stdout piped"));
            let mut reply = String::new();
            if output.read_line(&mut reply).is_ok() && reply.trim() == "ready" {
                let stdin = child.stdin.take();
                return Ok(Self { child, stdin });
            }
            let output = child.wait_with_output().map_err(|e| e.to_string())?;
            let error = String::from_utf8_lossy(&output.stderr);
            Err(format!("pkexec / nftables ({}): {}", output.status, error.trim()))
        }
    }

    impl Drop for RestartGuard {
        fn drop(&mut self) {
            // Закрытие канала освобождает блокировку и при аварийном выходе Foxray.
            drop(self.stdin.take());
            let _ = self.child.wait();
        }
    }

    pub fn helper_main() -> i32 {
        let table = format!("foxray_restart_{}", std::process::id());
        let install = format!(
            "add table inet {table}\n\
             add chain inet {table} output {{ type filter hook output priority -300; policy drop; }}\n\
             add rule inet {table} output oifname \"lo\" accept\n"
        );
        if let Err(e) = nft(&install) {
            eprintln!("{e}");
            return 1;
        }
        let mut out = io::stdout().lock();
        if writeln!(out, "ready").and_then(|_| out.flush()).is_ok() {
            let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        }
        if let Err(e) = nft(&format!("delete table inet {table}\n")) {
            eprintln!("{e}");
            return 1;
        }
        0
    }
}

#[cfg(target_os = "linux")]
pub use platform::helper_main;
#[cfg(any(windows, target_os = "linux"))]
pub use platform::RestartGuard;

#[cfg(not(any(windows, target_os = "linux")))]
pub struct RestartGuard;

#[cfg(not(any(windows, target_os = "linux")))]
impl RestartGuard {
    pub fn start() -> Result<Self, String> {
        Err("защита недоступна на этой платформе".into())
    }
}
